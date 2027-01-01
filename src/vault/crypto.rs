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

/// Legacy header marker: master key derived from a user passphrase.
pub const KDF_ARGON2ID: &str = "argon2id";
/// TOTP header marker: master key derived from the per-machine TOTP secret.
pub const KDF_TOTP: &str = "argon2id+totp";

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

impl VaultHeader {
    /// True when this vault is unlocked with TOTP rather than a passphrase.
    pub fn is_totp(&self) -> bool {
        self.kdf == KDF_TOTP
    }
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

/// Argon2id key derivation shared by vault keys and the TOTP transport copy.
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
        let salt = B64.decode(&header.salt_b64).context("invalid vault salt")?;
        let bytes = derive_key(passphrase, &salt, header.mem_kib, header.iterations, header.parallelism)?;
        Ok(Self { bytes })
    }

    /// Legacy passphrase vault creation.
    pub fn create_vault(passphrase: &str) -> Result<(VaultHeader, Self)> {
        Self::create_vault_with_params(passphrase, 65_536, 3, 1)
    }

    pub fn create_vault_with_params(
        passphrase: &str,
        mem_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(VaultHeader, Self)> {
        Self::create_with_kdf(passphrase, KDF_ARGON2ID, mem_kib, iterations, parallelism)
    }

    /// Creates a TOTP vault whose master key is derived from the Base32 secret.
    pub fn create_totp_vault(totp_secret_b32: &str) -> Result<(VaultHeader, Self)> {
        Self::create_totp_vault_with_params(totp_secret_b32, 65_536, 3, 1)
    }

    pub fn create_totp_vault_with_params(
        totp_secret_b32: &str,
        mem_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(VaultHeader, Self)> {
        Self::create_with_kdf(totp_secret_b32, KDF_TOTP, mem_kib, iterations, parallelism)
    }

    fn create_with_kdf(
        secret_material: &str,
        kdf: &str,
        mem_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(VaultHeader, Self)> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut header = VaultHeader {
            version: 1,
            kdf: kdf.into(),
            mem_kib,
            iterations,
            parallelism,
            salt_b64: B64.encode(salt),
            canary_b64: String::new(),
        };
        let key = Self::derive(secret_material, &header)?;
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

/// On-disk envelope for the passphrase-encrypted TOTP secret copy synced
/// in the vault repo (`totp.secret.enc`). The sync passphrase is never
/// stored anywhere; it only exists in memory while sealing/opening.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransportEnvelope {
    pub version: u8,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

const TRANSPORT_AAD: &[u8] = b"n7ssh:v1:totp-transport";
const TRANSPORT_VERSION: u8 = 1;

pub fn seal_totp_transport(passphrase: &str, secret_b32: &str) -> Result<TransportEnvelope> {
    seal_totp_transport_with_params(passphrase, secret_b32, 65_536, 3, 1)
}

pub fn seal_totp_transport_with_params(
    passphrase: &str,
    secret_b32: &str,
    mem_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<TransportEnvelope> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = derive_key(passphrase, &salt, mem_kib, iterations, parallelism)?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: secret_b32.as_bytes(), aad: TRANSPORT_AAD },
        )
        .map_err(|_| anyhow::anyhow!("totp transport encryption failed"))?;
    Ok(TransportEnvelope {
        version: TRANSPORT_VERSION,
        mem_kib,
        iterations,
        parallelism,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn open_totp_transport(passphrase: &str, env: &TransportEnvelope) -> Result<Zeroizing<String>> {
    if env.version != TRANSPORT_VERSION {
        bail!("unsupported totp transport version {}", env.version);
    }
    let salt = B64.decode(&env.salt_b64).context("invalid totp transport salt")?;
    let nonce = B64.decode(&env.nonce_b64).context("invalid totp transport nonce")?;
    if nonce.len() != 24 {
        bail!("invalid totp transport nonce length");
    }
    let ct = B64.decode(&env.ciphertext_b64).context("invalid totp transport ciphertext")?;
    let key = derive_key(passphrase, &salt, env.mem_kib, env.iterations, env.parallelism)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: TRANSPORT_AAD })
        .map_err(|_| anyhow::anyhow!("wrong TOTP sync passphrase or corrupt totp.secret.enc"))?;
    Ok(Zeroizing::new(
        String::from_utf8(plain).context("corrupt totp transport plaintext")?,
    ))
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
    fn totp_transport_roundtrip_and_wrong_passphrase_fails() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let env = seal_totp_transport_with_params("sync passphrase", secret, 1024, 1, 1).unwrap();
        assert!(!env.ciphertext_b64.contains("GEZD"), "secret must not appear in ciphertext");
        assert_eq!(open_totp_transport("sync passphrase", &env).unwrap().as_str(), secret);
        assert!(open_totp_transport("wrong passphrase", &env).is_err());
        let mut tampered = env.clone();
        tampered.ciphertext_b64 = B64.encode(b"tampered-ciphertext-0123456789");
        assert!(open_totp_transport("sync passphrase", &tampered).is_err());
    }

    #[test]
    fn totp_vault_marks_header_and_rejects_wrong_secret() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let (header, key) = MasterKey::create_totp_vault_with_params(secret, 1024, 1, 1).unwrap();
        assert!(header.is_totp());
        assert!(key.verify_canary(&header).is_ok());

        let other = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        let wrong = MasterKey::derive(other, &header).unwrap();
        assert!(wrong.verify_canary(&header).is_err());

        // Legacy headers are not mistaken for TOTP vaults.
        let (legacy, _) = MasterKey::create_vault_with_params("pass", 1024, 1, 1).unwrap();
        assert!(!legacy.is_totp());
    }
}
