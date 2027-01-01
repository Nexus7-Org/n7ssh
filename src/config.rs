use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub theme: String,
    pub font_size: u16,
    pub crt_effect: bool,
    pub scanlines: bool,
    pub glow: bool,
    pub vignette: bool,
    pub tint_terminal_ansi: bool,
    pub repo_dir: PathBuf,
    pub download_dir: PathBuf,
    pub git_remote: String,
    /// Hosting provider used by the token wizard: "", "github" or "gitlab".
    pub git_provider: String,
    pub auto_sync: bool,
    pub vault_lock_minutes: u64,
    pub show_hosts_panel: bool,
    pub show_sftp_panel: bool,
    pub hosts_width: u16,
    pub sftp_width: u16,
    pub window_width: u32,
    pub window_height: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            theme: "CRT-Orange".into(),
            font_size: 16,
            crt_effect: true,
            scanlines: true,
            glow: true,
            vignette: true,
            tint_terminal_ansi: true,
            repo_dir: data_dir().join("repo"),
            download_dir: default_download_dir(),
            git_remote: String::new(),
            git_provider: String::new(),
            auto_sync: true,
            vault_lock_minutes: 15,
            show_hosts_panel: true,
            show_sftp_panel: true,
            hosts_width: 26,
            sftp_width: 34,
            window_width: 1440,
            window_height: 860,
        }
    }
}

pub fn home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    // Windows normally has no HOME (Git Bash/MSYS may set one, handled
    // above), so fall back to the standard Windows profile variables.
    // Without this, home resolves to "." and config/repo/totp.secret end
    // up relative to whatever directory the app was launched from.
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile);
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            return PathBuf::from(drive).join(path);
        }
    }
    PathBuf::from(".")
}

pub fn config_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("n7ssh")
}

pub fn data_dir() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("share"))
        .join("n7ssh")
}

fn default_download_dir() -> PathBuf {
    let dl = home_dir().join("Downloads");
    if dl.is_dir() { dl } else { home_dir() }
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.toml")
}

impl Config {
    pub fn load() -> Self {
        let path = config_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        write_atomic(&path, body.as_bytes())
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
