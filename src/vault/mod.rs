pub mod crypto;
pub mod git;
pub mod store;

use anyhow::{Result, bail};
use crypto::{MasterKey, SecretPayload};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use store::{Host, SecretInfo, VaultStore};

/// How the vault at `repo_dir` is unlocked (if a vault exists at all).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultMode {
    None,
    Passphrase,
}

pub struct VaultManager {
    pub store: VaultStore,
    master_key: Option<MasterKey>,
    last_activity: Instant,
    pub hosts: Vec<Host>,
    pub secrets: Vec<SecretInfo>,
}

impl VaultManager {
    pub fn open(repo_dir: PathBuf) -> Result<Self> {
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
        })
    }

    pub fn vault_mode(&self) -> VaultMode {
        if !self.store.has_vault() {
            return VaultMode::None;
        }
        VaultMode::Passphrase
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

    /// Creates a new passphrase-protected vault or unlocks an existing one.
    /// Returns `true` when a new vault was created.
    pub fn init_or_unlock(&mut self, passphrase: &str) -> Result<bool> {
        if passphrase.is_empty() {
            bail!("passphrase must not be empty");
        }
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
    fn passphrase_vault_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let mut vm = VaultManager::open(tmp.path().join("repo")).unwrap();
        assert_eq!(vm.vault_mode(), VaultMode::None);
        assert!(vm.init_or_unlock("").is_err());
        assert!(vm.init_or_unlock("correct horse").unwrap());
        assert_eq!(vm.vault_mode(), VaultMode::Passphrase);
        assert!(vm.is_unlocked());

        let payload = SecretPayload {
            kind: SecretKind::Password,
            label: "DB".into(),
            secret: "s3cret".into(),
            passphrase: None,
        };
        vm.save_secret("db", &payload).unwrap();
        vm.lock();
        assert!(vm.init_or_unlock("wrong").is_err());
        assert!(!vm.init_or_unlock("correct horse").unwrap());
        assert_eq!(vm.load_secret("db").unwrap().secret, "s3cret");
    }
}
