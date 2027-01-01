use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const CANARY_PLAINTEXT: &[u8] = b"n7ssh-vault-canary-v1";
const CANARY_AAD: &[u8] = b"n7ssh:v1:canary";
const ENVELOPE_VERSION: u8 = 1;

/// Header marker: master key derived from a user passphrase.
pub const KDF_ARGON2ID: &str = "argon2id";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub kdf: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
    pub canary_b64: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Password,
    PrivateKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretPayload {
    #[zeroize(skip)]
    pub kind: SecretKind,
    pub label: String,
    /// Password string or PEM/OpenSSH private key body.
    pub secret: String,
    /// Optional passphrase for encrypted private keys.
    pub passphrase: Option<String>,
}

/// On-disk envelope stored in `secrets/<id>.enc` (plain JSON wrapper with AEAD ciphertext).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretEnvelope {
    pub version: u8,
    pub id: String,
    pub kind: SecretKind,
    pub label: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: Zeroizing<[u8; 32]>,
}

/// Argon2id key derivation shared by vault keys.
fn derive_key(
    material: &str,
    salt: &[u8],
    mem_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(mem_kib, iterations, parallelism, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(material.as_bytes(), salt, &mut *out)
        .map_err(|e| anyhow::anyhow!("argon2 key derivation failed: {e}"))?;
    Ok(out)
}

impl MasterKey {
    pub fn derive(passphrase: &str, header: &VaultHeader) -> Result<Self> {
        if header.kdf != KDF_ARGON2ID {
            bail!("unsupported vault KDF '{}' (passphrase-only vaults are supported)", header.kdf);
        }
        let salt = B64.decode(&header.salt_b64).context("invalid vault salt")?;
        let bytes = derive_key(passphrase, &salt, header.mem_kib, header.iterations, header.parallelism)?;
        Ok(Self { bytes })
    }

    pub fn create_vault(passphrase: &str) -> Result<(VaultHeader, Self)> {
        Self::create_vault_with_params(passphrase, 65_536, 3, 1)
    }

    pub fn create_vault_with_params(
        passphrase: &str,
        mem_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(VaultHeader, Self)> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut header = VaultHeader {
            version: 1,
            kdf: KDF_ARGON2ID.into(),
            mem_kib,
            iterations,
            parallelism,
            salt_b64: B64.encode(salt),
            canary_b64: String::new(),
        };
        let key = Self::derive(passphrase, &header)?;
        let canary = key.seal_raw(CANARY_PLAINTEXT, CANARY_AAD)?;
        header.canary_b64 = B64.encode(canary);
        Ok((header, key))
    }

    pub fn verify_canary(&self, header: &VaultHeader) -> Result<()> {
        let raw = B64.decode(&header.canary_b64).context("corrupt vault canary")?;
        let plain = self
            .open_raw(&raw, CANARY_AAD)
            .map_err(|_| anyhow::anyhow!("incorrect vault unlock secret"))?;
        if plain.as_slice() != CANARY_PLAINTEXT {
            bail!("incorrect vault unlock secret");
        }
        Ok(())
    }

    pub fn encrypt_secret(&self, id: &str, payload: &SecretPayload) -> Result<SecretEnvelope> {
        let mut json = Zeroizing::new(serde_json::to_vec(payload)?);
        let aad = format!("n7ssh:v1:secret:{id}");
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&*self.bytes).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload { msg: &json, aad: aad.as_bytes() },
            )
            .map_err(|_| anyhow::anyhow!("secret encryption failed"))?;
        json.zeroize();
        Ok(SecretEnvelope {
            version: ENVELOPE_VERSION,
            id: id.to_string(),
            kind: payload.kind,
            label: payload.label.clone(),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
        })
    }

    pub fn decrypt_secret(&self, id: &str, env: &SecretEnvelope) -> Result<SecretPayload> {
        if env.version != ENVELOPE_VERSION {
            bail!("unsupported secret envelope version {}", env.version);
        }
        if env.id != id {
            bail!("secret id mismatch: file {id} vs envelope {}", env.id);
        }
        let nonce = B64.decode(&env.nonce_b64).context("invalid secret nonce")?;
        if nonce.len() != 24 {
            bail!("invalid XChaCha20 nonce length");
        }
        let ct = B64.decode(&env.ciphertext_b64).context("invalid secret ciphertext")?;
        let aad = format!("n7ssh:v1:secret:{id}");
        let cipher = XChaCha20Poly1305::new((&*self.bytes).into());
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload { msg: &ct, aad: aad.as_bytes() },
                )
                .map_err(|_| anyhow::anyhow!("decryption failed for secret '{id}' (wrong key or tampered)"))?,
        );
        let payload: SecretPayload = serde_json::from_slice(&plain).context("corrupt secret payload")?;
        Ok(payload)
    }

    fn seal_raw(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&*self.bytes).into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .map_err(|_| anyhow::anyhow!("aead seal failed"))?;
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_raw(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < 24 + 16 {
            bail!("ciphertext too short");
        }
        let (nonce, ct) = blob.split_at(24);
        let cipher = XChaCha20Poly1305::new((&*self.bytes).into());
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| anyhow::anyhow!("aead open failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_and_tamper_resistance() {
        // Use fast KDF params in unit tests so suite stays instantaneous.
        let (header, key) = MasterKey::create_vault_with_params("hunter2-master", 1024, 1, 1).unwrap();
        assert!(key.verify_canary(&header).is_ok());

        let wrong = MasterKey::derive("wrong-pass", &header).unwrap();
        assert!(wrong.verify_canary(&header).is_err());

        let payload = SecretPayload {
            kind: SecretKind::PrivateKey,
            label: "Prod Deploy".into(),
            secret: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----".into(),
            passphrase: Some("key-pass".into()),
        };
        let env1 = key.encrypt_secret("prod-key", &payload).unwrap();
        let env2 = key.encrypt_secret("prod-key", &payload).unwrap();
        assert_ne!(env1.nonce_b64, env2.nonce_b64, "each encryption uses a fresh nonce");
        assert!(!env1.ciphertext_b64.contains("OPENSSH"));

        let dec = key.decrypt_secret("prod-key", &env1).unwrap();
        assert_eq!(dec.secret, payload.secret);
        assert_eq!(dec.passphrase, payload.passphrase);

        // Moving ciphertext to another secret id must fail AAD check.
        let mut swapped = env1.clone();
        swapped.id = "other-key".into();
        assert!(key.decrypt_secret("other-key", &swapped).is_err());
    }

    #[test]
    fn unsupported_kdf_is_rejected() {
        let (mut header, _) = MasterKey::create_vault_with_params("pass", 1024, 1, 1).unwrap();
        header.kdf = "scrypt".into();
        assert!(MasterKey::derive("pass", &header).is_err());
    }
}
