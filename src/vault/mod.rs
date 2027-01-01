pub mod crypto;
pub mod git;
pub mod store;
pub mod totp;

use anyhow::{Result, bail};
use crypto::{
    MasterKey, SecretPayload, TransportEnvelope, open_totp_transport, seal_totp_transport,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use store::{Host, SecretInfo, VaultStore};

/// How the vault at `repo_dir` is unlocked (if a vault exists at all).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultMode {
    None,
    Totp,
    /// Vault created with the old master-passphrase flow; still unlockable.
    LegacyPassphrase,
}

pub struct VaultManager {
    pub store: VaultStore,
    master_key: Option<MasterKey>,
    last_activity: Instant,
    pub hosts: Vec<Host>,
    pub secrets: Vec<SecretInfo>,
    totp_secret_path: PathBuf,
}

impl VaultManager {
    pub fn open(repo_dir: PathBuf) -> Result<Self> {
        Self::open_with_totp_path(repo_dir, totp::default_secret_path())
    }

    pub fn open_with_totp_path(repo_dir: PathBuf, totp_secret_path: PathBuf) -> Result<Self> {
        let store = VaultStore::new(repo_dir);
        let _ = store.ensure_dirs();
        let hosts = store.list_hosts().unwrap_or_default();
        let secrets = store.list_secrets().unwrap_or_default();
        Ok(Self {
            store,
            master_key: None,
            last_activity: Instant::now(),
            hosts,
            secrets,
            totp_secret_path,
        })
    }

    /// Overrides where the per-machine TOTP secret is kept (used by tests).
    #[cfg(test)]
    pub fn set_totp_secret_path(&mut self, path: PathBuf) {
        self.totp_secret_path = path;
    }

    pub fn vault_mode(&self) -> VaultMode {
        if !self.store.has_vault() {
            return VaultMode::None;
        }
        match self.store.load_header() {
            Ok(h) if h.is_totp() => VaultMode::Totp,
            _ => VaultMode::LegacyPassphrase,
        }
    }

    /// The Base32 TOTP secret stored on this machine, if present and valid.
    /// When the local file is missing, a user-synced copy in the repo
    /// (`totp.secret`, written via the TOTP Backup modal on another PC) is
    /// adopted — but only after it verifies against this vault's canary —
    /// and persisted locally for subsequent unlocks.
    pub fn local_totp_secret(&self) -> Option<String> {
        if let Some(s) = totp::load_local_secret(&self.totp_secret_path) {
            return Some(s);
        }
        let synced = totp::load_local_secret(&self.store.totp_sync_path())?;
        let header = self.store.load_header().ok()?;
        if !header.is_totp() {
            return None;
        }
        let key = MasterKey::derive(&synced, &header).ok()?;
        key.verify_canary(&header).ok()?;
        let _ = totp::save_local_secret(&self.totp_secret_path, &synced);
        Some(synced)
    }

    /// The user-synced plaintext TOTP secret in the repo, if present/valid.
    pub fn synced_totp_secret(&self) -> Option<String> {
        totp::load_local_secret(&self.store.totp_sync_path())
    }

    pub fn has_synced_totp_secret(&self) -> bool {
        self.synced_totp_secret().is_some() || self.store.totp_enc_path().is_file()
    }

    /// Opt-in: write this machine's TOTP secret into the vault repo
    /// encrypted under a user-chosen sync passphrase (`totp.secret.enc`,
    /// Argon2id + XChaCha20-Poly1305) so other PCs can adopt it after a
    /// Git sync by entering the passphrase once at unlock. The passphrase
    /// itself is never stored. Any legacy plaintext synced copy is
    /// removed. Refuses unless the local secret actually unlocks this
    /// vault. NOTE: anyone with the repo *and* the passphrase can decrypt
    /// the vault — use a strong, unique passphrase.
    pub fn sync_totp_secret_encrypted(&self, passphrase: &str) -> Result<()> {
        if passphrase.is_empty() {
            bail!("sync passphrase must not be empty");
        }
        let secret = totp::load_local_secret(&self.totp_secret_path).ok_or_else(|| {
            anyhow::anyhow!("no local TOTP secret on this machine to sync")
        })?;
        if self.local_totp_matches_vault() != Some(true) {
            bail!("local TOTP secret does not match this vault — not syncing it");
        }
        let env = seal_totp_transport(passphrase, &secret)?;
        let body = serde_json::to_vec_pretty(&env)?;
        crate::config::write_atomic(&self.store.totp_enc_path(), &body)?;
        if self.store.totp_sync_path().exists() {
            let _ = std::fs::remove_file(self.store.totp_sync_path());
        }
        Ok(())
    }

    /// Tries the passphrase-encrypted synced copy with `passphrase`.
    /// Returns the canonical Base32 secret on success.
    fn decrypt_synced_totp_secret(&self, passphrase: &str) -> Option<String> {
        let text = std::fs::read_to_string(self.store.totp_enc_path()).ok()?;
        let env: TransportEnvelope = serde_json::from_slice(text.as_bytes()).ok()?;
        let plain = open_totp_transport(passphrase, &env).ok()?;
        totp::normalize_secret(&plain).ok()
    }

    /// Resolves unlock input on a machine without a local secret: first
    /// as the sync passphrase for the encrypted repo copy, then as a
    /// pasted Base32 secret / otpauth:// URI.
    fn resolve_unlock_secret(&self, input: &str) -> Result<String> {
        if self.store.totp_enc_path().is_file()
            && let Some(secret) = self.decrypt_synced_totp_secret(input)
        {
            return Ok(secret);
        }
        totp::parse_secret_input(input)
    }

    /// Removes the synced TOTP secret copies (encrypted and any legacy
    /// plaintext) from the repo working tree. Synced material remains in
    /// older Git commits/history regardless.
    pub fn remove_synced_totp_secret(&self) -> Result<()> {
        for path in [self.store.totp_enc_path(), self.store.totp_sync_path()] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// True if a local TOTP secret exists AND matches the current `vault.toml` canary.
    /// Returns `None` if no local secret exists or the vault is not a TOTP vault.
    pub fn local_totp_matches_vault(&self) -> Option<bool> {
        let secret = self.local_totp_secret()?;
        let header = self.store.load_header().ok()?;
        if !header.is_totp() {
            return None;
        }
        let Ok(key) = MasterKey::derive(&secret, &header) else {
            return Some(false);
        };
        Some(key.verify_canary(&header).is_ok())
    }

    pub fn reload(&mut self) -> Result<()> {
        self.hosts = self.store.list_hosts()?;
        self.secrets = self.store.list_secrets()?;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn check_autolock(&mut self, minutes: u64) -> bool {
        if minutes == 0 || self.master_key.is_none() {
            return false;
        }
        if self.last_activity.elapsed() >= Duration::from_secs(minutes * 60) {
            self.lock();
            return true;
        }
        false
    }

    pub fn lock(&mut self) {
        self.master_key = None;
    }

    /// Legacy passphrase flow (only used for vaults created before TOTP).
    pub fn init_or_unlock(&mut self, passphrase: &str) -> Result<bool> {
        if self.store.has_vault() {
            let header = self.store.load_header()?;
            let key = MasterKey::derive(passphrase, &header)?;
            key.verify_canary(&header)?;
            self.master_key = Some(key);
            self.touch();
            Ok(false)
        } else {
            let (header, key) = MasterKey::create_vault(passphrase)?;
            self.store.save_header(&header)?;
            self.master_key = Some(key);
            self.touch();
            Ok(true)
        }
    }

    /// Creates a TOTP vault, confirming `code` against `secret_b32` first.
    /// Derives the master key from the secret, and persists the secret locally.
    pub fn init_totp_vault(&mut self, secret_b32: &str, code: &str, now_secs: u64) -> Result<()> {
        let canonical = totp::normalize_secret(secret_b32)?;
        if !totp::verify_code(&canonical, code, now_secs) {
            bail!("invalid TOTP code (check your authenticator and device clock)");
        }
        let (header, key) = MasterKey::create_totp_vault(&canonical)?;
        self.store.save_header(&header)?;
        totp::save_local_secret(&self.totp_secret_path, &canonical)?;
        self.master_key = Some(key);
        self.touch();
        Ok(())
    }

    /// Unlocks a TOTP vault. Uses `secret_b32` when supplied (new PC /
    /// restored local secret — either the sync passphrase for the encrypted
    /// repo copy or the Base32 secret itself) or the per-machine stored
    /// secret otherwise; a valid code is required before the master key is
    /// derived.
    pub fn unlock_with_totp(&mut self, secret_b32: Option<&str>, code: &str, now_secs: u64) -> Result<()> {
        let header = self.store.load_header()?;
        if !header.is_totp() {
            bail!("this vault uses a legacy master passphrase; unlock with the passphrase");
        }
        let supplied = secret_b32.filter(|s| !s.trim().is_empty());
        let secret = match supplied {
            Some(s) => self.resolve_unlock_secret(s)?,
            None => self.local_totp_secret().ok_or_else(|| {
                anyhow::anyhow!("no TOTP secret stored on this machine — enter your Base32 backup secret")
            })?,
        };
        if !totp::verify_code(&secret, code, now_secs) {
            bail!("invalid TOTP code (check your authenticator and device clock)");
        }
        let key = MasterKey::derive(&secret, &header)?;
        key.verify_canary(&header)
            .map_err(|_| anyhow::anyhow!("TOTP secret does not match this vault"))?;
        self.master_key = Some(key);
        self.touch();
        if totp::load_local_secret(&self.totp_secret_path).as_deref() != Some(secret.as_str()) {
            totp::save_local_secret(&self.totp_secret_path, &secret)?;
        }
        Ok(())
    }

    pub fn save_host(&mut self, host: &mut Host) -> Result<()> {
        self.store.save_host(host)?;
        self.reload()
    }

    pub fn delete_host(&mut self, id: &str) -> Result<()> {
        self.store.delete_host(id)?;
        self.reload()
    }

    pub fn save_secret(&mut self, id: &str, payload: &SecretPayload) -> Result<String> {
        let key = self
            .master_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
        let clean = self.store.save_secret(key, id, payload)?;
        self.touch();
        self.reload()?;
        Ok(clean)
    }

    pub fn load_secret(&mut self, id: &str) -> Result<SecretPayload> {
        let key = self
            .master_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
        let payload = self.store.load_secret(key, id)?;
        self.touch();
        Ok(payload)
    }

    pub fn delete_secret(&mut self, id: &str) -> Result<()> {
        self.store.delete_secret(id)?;
        self.reload()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::crypto::SecretKind;

    #[test]
    fn totp_vault_roundtrip_and_second_machine_secret_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let secret_path = tmp.path().join("totp.secret");
        let mut vm = VaultManager::open_with_totp_path(repo, secret_path.clone()).unwrap();
        assert_eq!(vm.vault_mode(), VaultMode::None);

        let secret = totp::generate_secret();
        let now = 1_800_000_000u64;
        let code = totp::code_for_secret(&secret, now).unwrap();
        let bad = if code == "000000" { "000001" } else { "000000" };
        assert!(vm.init_totp_vault(&secret, bad, now).is_err(), "wrong code must not create the vault");
        assert_eq!(vm.vault_mode(), VaultMode::None);

        vm.init_totp_vault(&secret, &code, now).unwrap();
        assert!(vm.is_unlocked());
        assert_eq!(vm.vault_mode(), VaultMode::Totp);
        assert_eq!(vm.local_totp_secret().as_deref(), Some(secret.as_str()));

        let payload = SecretPayload {
            kind: SecretKind::Password,
            label: "DB".into(),
            secret: "s3cret".into(),
            passphrase: None,
        };
        vm.save_secret("db", &payload).unwrap();
        vm.lock();

        assert!(vm.unlock_with_totp(None, bad, now).is_err());
        vm.unlock_with_totp(None, &code, now).unwrap();
        assert_eq!(vm.load_secret("db").unwrap().secret, "s3cret");

        // Second machine: no local secret file, must enter the Base32 backup.
        vm.lock();
        std::fs::remove_file(&secret_path).unwrap();
        assert!(vm.unlock_with_totp(None, &code, now).is_err());
        vm.unlock_with_totp(Some(&secret), &code, now).unwrap();
        assert!(secret_path.exists(), "secret is re-saved locally after a successful unlock");

        // A different valid secret must fail the canary check.
        vm.lock();
        std::fs::remove_file(&secret_path).unwrap();
        let other = totp::generate_secret();
        let other_code = totp::code_for_secret(&other, now).unwrap();
        assert!(vm.unlock_with_totp(Some(&other), &other_code, now).is_err());
        assert!(!secret_path.exists(), "a wrong secret must not be persisted");
    }

    #[test]
    fn totp_secret_syncs_encrypted_and_unlocks_second_machine_with_passphrase() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let secret_path = tmp.path().join("totp.secret");
        let mut vm = VaultManager::open_with_totp_path(repo.clone(), secret_path.clone()).unwrap();

        let secret = totp::generate_secret();
        let now = 1_800_000_000u64;
        let code = totp::code_for_secret(&secret, now).unwrap();
        vm.init_totp_vault(&secret, &code, now).unwrap();

        // Opt-in encrypted sync: empty passphrase refused, ciphertext (not
        // plaintext) lands in the repo.
        assert!(!vm.has_synced_totp_secret());
        assert!(vm.sync_totp_secret_encrypted("").is_err());
        vm.sync_totp_secret_encrypted("correct horse battery staple").unwrap();
        assert!(repo.join("totp.secret.enc").exists(), "encrypted synced copy in repo");
        assert!(!repo.join("totp.secret").exists(), "no plaintext copy written");
        assert!(vm.has_synced_totp_secret());

        // Second machine: no local secret. Passphrase + code adopts it.
        vm.lock();
        std::fs::remove_file(&secret_path).unwrap();
        assert!(vm.unlock_with_totp(None, &code, now).is_err());
        assert!(vm.unlock_with_totp(Some("wrong passphrase"), &code, now).is_err());
        assert!(!secret_path.exists(), "failed attempts persist nothing");
        vm.unlock_with_totp(Some("correct horse battery staple"), &code, now).unwrap();
        assert!(secret_path.exists(), "secret adopted and saved locally");
        assert_eq!(vm.local_totp_secret().as_deref(), Some(secret.as_str()));

        // Pasting the raw Base32 secret still works as a fallback.
        vm.lock();
        std::fs::remove_file(&secret_path).unwrap();
        vm.unlock_with_totp(Some(&secret), &code, now).unwrap();

        // Removal stops adoption once the local copy is also gone.
        vm.lock();
        vm.remove_synced_totp_secret().unwrap();
        assert!(!repo.join("totp.secret.enc").exists());
        std::fs::remove_file(&secret_path).unwrap();
        assert!(vm.unlock_with_totp(None, &code, now).is_err());
        assert!(vm.unlock_with_totp(Some("correct horse battery staple"), &code, now).is_err());
    }

    #[test]
    fn legacy_passphrase_vault_still_detected_and_unlocks() {
        let tmp = tempfile::tempdir().unwrap();
        let mut vm = VaultManager::open_with_totp_path(tmp.path().join("repo"), tmp.path().join("totp.secret")).unwrap();
        assert!(vm.init_or_unlock("pass").unwrap());
        assert_eq!(vm.vault_mode(), VaultMode::LegacyPassphrase);
        vm.lock();
        assert!(vm.unlock_with_totp(None, "123456", 0).is_err());
        assert!(!vm.init_or_unlock("pass").unwrap());
        assert!(vm.is_unlocked());
    }
}
