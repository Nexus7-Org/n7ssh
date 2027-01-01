use crate::{
    config::write_atomic,
    vault::crypto::{MasterKey, SecretEnvelope, SecretKind, SecretPayload, VaultHeader},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMethod {
    Agent,
    Secret { secret_id: String },
    KeyFile { path: String },
    Prompt,
}

impl Default for AuthMethod {
    fn default() -> Self {
        Self::Agent
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    pub id: String,
    pub name: String,
    pub group: String,
    pub tags: Vec<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: AuthMethod,
    pub jump_host: Option<String>,
    pub sftp_default_dir: Option<String>,
    pub follow_cwd: bool,
    pub notes: String,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            group: "default".into(),
            tags: vec![],
            host: String::new(),
            port: 22,
            user: default_user(),
            auth: AuthMethod::Agent,
            jump_host: None,
            sftp_default_dir: None,
            follow_cwd: true,
            notes: String::new(),
        }
    }
}

fn default_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into())
}

#[derive(Clone, Debug)]
pub struct SecretInfo {
    pub id: String,
    pub kind: SecretKind,
    pub label: String,
}

pub fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() { "item".into() } else { trimmed }
}

/// Optional plaintext copy of the TOTP secret inside the vault repo
/// (legacy sync format; still adopted on unlock for compatibility).
/// Its presence means second PCs adopt the secret after a normal Git
/// sync — and that anyone with the repo can decrypt the vault.
pub const TOTP_SYNC_FILE: &str = "totp.secret";

/// Passphrase-encrypted copy of the TOTP secret inside the vault repo,
/// written when the user opts in (TOTP Backup modal, `s`). Second PCs
/// enter the sync passphrase once at unlock to adopt the secret.
pub const TOTP_ENC_FILE: &str = "totp.secret.enc";

pub struct VaultStore {
    root: PathBuf,
}

impl VaultStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn hosts_dir(&self) -> PathBuf {
        self.root.join("hosts")
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.root.join("secrets")
    }

    pub fn themes_dir(&self) -> PathBuf {
        self.root.join("themes")
    }

    pub fn header_path(&self) -> PathBuf {
        self.root.join("vault.toml")
    }

    pub fn totp_sync_path(&self) -> PathBuf {
        self.root.join(TOTP_SYNC_FILE)
    }

    pub fn totp_enc_path(&self) -> PathBuf {
        self.root.join(TOTP_ENC_FILE)
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(self.hosts_dir())?;
        std::fs::create_dir_all(self.secrets_dir())?;
        std::fs::create_dir_all(self.themes_dir())?;
        Ok(())
    }

    pub fn has_vault(&self) -> bool {
        self.header_path().is_file()
    }

    pub fn load_header(&self) -> Result<VaultHeader> {
        let text = std::fs::read_to_string(self.header_path()).context("reading vault.toml")?;
        Ok(toml::from_str(&text)?)
    }

    pub fn save_header(&self, header: &VaultHeader) -> Result<()> {
        self.ensure_dirs()?;
        let body = toml::to_string_pretty(header)?;
        write_atomic(&self.header_path(), body.as_bytes())
    }

    pub fn list_hosts(&self) -> Result<Vec<Host>> {
        let dir = self.hosts_dir();
        if !dir.is_dir() {
            return Ok(vec![]);
        }
        let mut hosts = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "toml") {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(mut h) = toml::from_str::<Host>(&text)
            {
                if h.id.is_empty() {
                    h.id = path.file_stem().and_then(|s| s.to_str()).unwrap_or("host").into();
                }
                if h.name.is_empty() {
                    h.name = h.id.clone();
                }
                hosts.push(h);
            }
        }
        hosts.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.name.cmp(&b.name)));
        Ok(hosts)
    }

    pub fn save_host(&self, host: &mut Host) -> Result<()> {
        self.ensure_dirs()?;
        if host.id.is_empty() {
            host.id = slugify(if host.name.is_empty() { &host.host } else { &host.name });
        }
        if host.name.is_empty() {
            host.name = host.id.clone();
        }
        let path = self.hosts_dir().join(format!("{}.toml", host.id));
        let body = toml::to_string_pretty(host)?;
        write_atomic(&path, body.as_bytes())
    }

    pub fn delete_host(&self, id: &str) -> Result<()> {
        let path = self.hosts_dir().join(format!("{id}.toml"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn list_secrets(&self) -> Result<Vec<SecretInfo>> {
        let dir = self.secrets_dir();
        if !dir.is_dir() {
            return Ok(vec![]);
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "enc") {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(env) = serde_json::from_str::<SecretEnvelope>(&text)
            {
                out.push(SecretInfo { id: env.id, kind: env.kind, label: env.label });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn save_secret(&self, key: &MasterKey, id: &str, payload: &SecretPayload) -> Result<String> {
        self.ensure_dirs()?;
        let clean_id = slugify(id);
        let env = key.encrypt_secret(&clean_id, payload)?;
        let body = serde_json::to_string_pretty(&env)?;
        let path = self.secrets_dir().join(format!("{clean_id}.enc"));
        write_atomic(&path, body.as_bytes())?;
        Ok(clean_id)
    }

    pub fn load_secret(&self, key: &MasterKey, id: &str) -> Result<SecretPayload> {
        let path = self.secrets_dir().join(format!("{id}.enc"));
        let text = std::fs::read_to_string(&path).with_context(|| format!("secret '{id}' not found"))?;
        let env: SecretEnvelope = serde_json::from_str(&text).context("parsing secret envelope")?;
        key.decrypt_secret(id, &env)
    }

    pub fn delete_secret(&self, id: &str) -> Result<()> {
        let path = self.secrets_dir().join(format!("{id}.enc"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Parses standard `~/.ssh/config` blocks and imports non-wildcard entries.
    pub fn import_ssh_config(&self, ssh_config_path: &Path) -> Result<usize> {
        if !ssh_config_path.is_file() {
            bail!("{} does not exist", ssh_config_path.display());
        }
        let text = std::fs::read_to_string(ssh_config_path)?;
        let existing: std::collections::HashSet<String> =
            self.list_hosts()?.into_iter().map(|h| h.id).collect();
        let mut imported = 0usize;
        let mut cur: Option<Host> = None;

        let flush = |cur: &mut Option<Host>, imported: &mut usize| -> Result<()> {
            if let Some(mut h) = cur.take() {
                if !h.host.is_empty() && !existing.contains(&h.id) {
                    self.save_host(&mut h)?;
                    *imported += 1;
                }
            }
            Ok(())
        };

        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
            let k = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let v = parts.next().unwrap_or("").trim().trim_matches('=').trim();
            if v.is_empty() {
                continue;
            }
            if k == "host" {
                flush(&mut cur, &mut imported)?;
                let alias = v.split_whitespace().next().unwrap_or("");
                if alias.is_empty() || alias.contains('*') || alias.contains('?') || alias.starts_with('!') {
                    continue;
                }
                cur = Some(Host {
                    id: slugify(alias),
                    name: alias.to_string(),
                    group: "ssh-config".into(),
                    host: alias.to_string(),
                    ..Host::default()
                });
                continue;
            }
            let Some(h) = cur.as_mut() else { continue };
            match k.as_str() {
                "hostname" => h.host = v.to_string(),
                "user" => h.user = v.to_string(),
                "port" => {
                    if let Ok(p) = v.parse() {
                        h.port = p;
                    }
                }
                "identityfile" => {
                    h.auth = AuthMethod::KeyFile { path: v.to_string() };
                }
                "proxyjump" => {
                    h.jump_host = Some(slugify(v));
                }
                _ => {}
            }
        }
        flush(&mut cur, &mut imported)?;
        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_ssh_config_ignoring_wildcards_and_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("ssh_config");
        std::fs::write(
            &cfg,
            r#"
Host *
    ServerAliveInterval 60

Host prod-api
    HostName 10.20.30.40
    User deploy
    Port 2222
    IdentityFile ~/.ssh/prod_ed25519
    ProxyJump bastion

Host staging
    HostName 10.20.30.50
    User ubuntu
"#,
        )
        .unwrap();

        let store = VaultStore::new(tmp.path().join("repo"));
        assert_eq!(store.import_ssh_config(&cfg).unwrap(), 2);
        // Re-importing should skip duplicates
        assert_eq!(store.import_ssh_config(&cfg).unwrap(), 0);

        let hosts = store.list_hosts().unwrap();
        assert_eq!(hosts.len(), 2);
        let api = hosts.iter().find(|h| h.id == "prod-api").unwrap();
        assert_eq!(api.host, "10.20.30.40");
        assert_eq!(api.port, 2222);
        assert_eq!(api.user, "deploy");
        assert_eq!(api.jump_host.as_deref(), Some("bastion"));
        assert_eq!(api.auth, AuthMethod::KeyFile { path: "~/.ssh/prod_ed25519".into() });
    }
}
