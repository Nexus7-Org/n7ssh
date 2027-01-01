pub mod crypto;
pub mod git;
pub mod store;
pub mod totp;

use anyhow::{Result, bail};
use crypto::{MasterKey, SecretPayload};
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
    pub fn local_totp_secret(&self) -> Option<String> {
        totp::load_local_secret(&self.totp_secret_path)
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

    /// Unlocks a TOTP vault. Uses `secret_b32` when supplied (new PC / restored
    /// local secret) or the per-machine stored secret otherwise; a valid code
    /// is required before the master key is derived.
    pub fn unlock_with_totp(&mut self, secret_b32: Option<&str>, code: &str, now_secs: u64) -> Result<()> {
        let header = self.store.load_header()?;
        if !header.is_totp() {
            bail!("this vault uses a legacy master passphrase; unlock with the passphrase");
        }
        let supplied = secret_b32.filter(|s| !s.trim().is_empty());
        let secret = match supplied {
            Some(s) => totp::parse_secret_input(s)?,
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
