use crate::{
    config::{Config, home_dir},
    gitapi::{GitProvider, RemoteRepo},
    ssh::{
        LocalEntry,
        client::{AuthChallenge, HostKeyChallenge},
        list_local_dir,
        sftp::format_size,
    },
    theme::{self, Theme},
    vault::{
        crypto::SecretKind,
        store::{AuthMethod, Host, SecretInfo},
    },
};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap},
};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct HostForm {
    pub original_id: Option<String>,
    pub name: String,
    pub group: String,
    pub host: String,
    pub port: String,
    pub user: String,
    /// 0=Agent, 1=Secret, 2=KeyFile, 3=Prompt, 4=VaultPassword, 5=VaultPrivateKey
    pub auth_idx: usize,
    pub auth_value: String,
    pub key_passphrase: String,
    pub jump_host: String,
    pub sftp_dir: String,
    pub notes: String,
    pub field: usize,
    pub browse_focused: bool,
    pub error: Option<String>,
}

impl HostForm {
    pub const FIELD_COUNT: usize = 10;

    pub fn field_count(&self) -> usize {
        if self.auth_idx == 5 { 11 } else { Self::FIELD_COUNT }
    }

    pub fn new_empty() -> Self {
        let d = Host::default();
        Self {
            original_id: None,
            name: String::new(),
            group: d.group,
            host: String::new(),
            port: d.port.to_string(),
            user: d.user,
            auth_idx: 0,
            auth_value: String::new(),
            key_passphrase: String::new(),
            jump_host: String::new(),
            sftp_dir: String::new(),
            notes: String::new(),
            field: 0,
            browse_focused: false,
            error: None,
        }
    }

    pub fn from_host(h: &Host) -> Self {
        let (auth_idx, auth_value) = match &h.auth {
            AuthMethod::Agent => (0, String::new()),
            AuthMethod::Secret { secret_id } => (1, secret_id.clone()),
            AuthMethod::KeyFile { path } => (2, path.clone()),
            AuthMethod::Prompt => (3, String::new()),
        };
        Self {
            original_id: Some(h.id.clone()),
            name: h.name.clone(),
            group: h.group.clone(),
            host: h.host.clone(),
            port: h.port.to_string(),
            user: h.user.clone(),
            auth_idx,
            auth_value,
            key_passphrase: String::new(),
            jump_host: h.jump_host.clone().unwrap_or_default(),
            sftp_dir: h.sftp_default_dir.clone().unwrap_or_default(),
            notes: h.notes.clone(),
            field: 0,
            browse_focused: false,
            error: None,
        }
    }

    pub fn auth_label(&self) -> &'static str {
        match self.auth_idx {
            0 => "SSH Agent / Default Keys",
            1 => "Vault Secret (Encrypted)",
            2 => "Local Key File",
            3 => "Interactive Password Prompt",
            4 => "Vault Password (Encrypted & Synced)",
            _ => "Vault Key (Encrypted & Synced)",
        }
    }

    pub fn active_is_masked(&self) -> bool {
        (self.auth_idx == 4 && self.field == 6) || (self.auth_idx == 5 && self.field == 7)
    }

    pub fn active_buf_mut(&mut self) -> Option<&mut String> {
        let is_vkey = self.auth_idx == 5;
        match self.field {
            0 => Some(&mut self.name),
            1 => Some(&mut self.group),
            2 => Some(&mut self.host),
            3 => Some(&mut self.port),
            4 => Some(&mut self.user),
            5 => None, // auth mode selector
            6 => Some(&mut self.auth_value),
            7 if is_vkey => Some(&mut self.key_passphrase),
            7 => Some(&mut self.jump_host),
            8 if is_vkey => Some(&mut self.jump_host),
            8 => Some(&mut self.sftp_dir),
            9 if is_vkey => Some(&mut self.sftp_dir),
            9 => Some(&mut self.notes),
            10 if is_vkey => Some(&mut self.notes),
            _ => None,
        }
    }

    pub fn active_buf(&self) -> Option<&str> {
        let is_vkey = self.auth_idx == 5;
        match self.field {
            0 => Some(&self.name),
            1 => Some(&self.group),
            2 => Some(&self.host),
            3 => Some(&self.port),
            4 => Some(&self.user),
            5 => None,
            6 => Some(&self.auth_value),
            7 if is_vkey => Some(&self.key_passphrase),
            7 => Some(&self.jump_host),
            8 if is_vkey => Some(&self.jump_host),
            8 => Some(&self.sftp_dir),
            9 if is_vkey => Some(&self.sftp_dir),
            9 => Some(&self.notes),
            10 if is_vkey => Some(&self.notes),
            _ => None,
        }
    }

    pub fn to_host_with_auth(&self, auth: AuthMethod) -> Result<Host, String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Hostname / IP is required".into());
        }
        let port: u16 = self.port.trim().parse().map_err(|_| "Port must be 1..65535".to_string())?;
        if port == 0 {
            return Err("Port must be 1..65535".to_string());
        }
        let user = self.user.trim();
        if user.is_empty() {
            return Err("Username is required".into());
        }
        let name = if self.name.trim().is_empty() {
            host.to_string()
        } else {
            self.name.trim().to_string()
        };
        let group = if self.group.trim().is_empty() {
            "default".to_string()
        } else {
            self.group.trim().to_string()
        };
        Ok(Host {
            id: self.original_id.clone().unwrap_or_default(),
            name,
            group,
            tags: vec![],
            host: host.to_string(),
            port,
            user: user.to_string(),
            auth,
            jump_host: (!self.jump_host.trim().is_empty()).then(|| self.jump_host.trim().to_string()),
            sftp_default_dir: (!self.sftp_dir.trim().is_empty()).then(|| self.sftp_dir.trim().to_string()),
            follow_cwd: true,
            notes: self.notes.trim().to_string(),
        })
    }

    pub fn to_host(&self) -> Result<Host, String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Hostname / IP is required".into());
        }
        let port: u16 = self.port.trim().parse().map_err(|_| "Port must be 1..65535".to_string())?;
        if port == 0 {
            return Err("Port must be 1..65535".into());
        }
        let user = self.user.trim();
        if user.is_empty() {
            return Err("Username is required".into());
        }
        let auth = match self.auth_idx {
            0 => AuthMethod::Agent,
            1 => {
                let sid = self.auth_value.trim();
                if sid.is_empty() {
                    return Err("Secret ID is required for Vault Secret auth".into());
                }
                AuthMethod::Secret { secret_id: sid.to_string() }
            }
            2 => {
                let p = self.auth_value.trim();
                if p.is_empty() {
                    return Err("Key file path is required".into());
                }
                AuthMethod::KeyFile { path: p.to_string() }
            }
            3 => AuthMethod::Prompt,
            _ => return Err("Secret must be encrypted in the vault first".into()),
        };
        let name = if self.name.trim().is_empty() {
            host.to_string()
        } else {
            self.name.trim().to_string()
        };
        let group = if self.group.trim().is_empty() {
            "default".to_string()
        } else {
            self.group.trim().to_string()
        };
        Ok(Host {
            id: self.original_id.clone().unwrap_or_default(),
            name,
            group,
            tags: vec![],
            host: host.to_string(),
            port,
            user: user.to_string(),
            auth,
            jump_host: (!self.jump_host.trim().is_empty()).then(|| self.jump_host.trim().to_string()),
            sftp_default_dir: (!self.sftp_dir.trim().is_empty()).then(|| self.sftp_dir.trim().to_string()),
            follow_cwd: true,
            notes: self.notes.trim().to_string(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SecretPickerState {
    pub query: String,
    /// Index into the filtered secret list.
    pub selected: usize,
    pub form: HostForm,
}

impl SecretPickerState {
    pub fn open_for_host(form: HostForm, secrets: &[SecretInfo]) -> Self {
        let cur = form.auth_value.trim();
        let selected = if cur.is_empty() {
            0
        } else {
            secrets.iter().position(|s| s.id.eq_ignore_ascii_case(cur)).unwrap_or(0)
        };
        Self { query: String::new(), selected, form }
    }

    fn token_matches(&self, s: &SecretInfo, token: &str) -> bool {
        let tag = match s.kind {
            SecretKind::Password => "password pass",
            SecretKind::PrivateKey => "key private-key",
        };
        s.id.to_lowercase().contains(token)
            || s.label.to_lowercase().contains(token)
            || tag.contains(token)
    }

    pub fn matches(&self, s: &SecretInfo) -> bool {
        let q = self.query.trim().to_lowercase();
        q.split_whitespace().all(|tok| self.token_matches(s, tok))
    }

    pub fn filtered<'a>(&self, secrets: &'a [SecretInfo]) -> Vec<&'a SecretInfo> {
        secrets.iter().filter(|s| self.matches(s)).collect()
    }
}

#[derive(Clone, Debug)]
pub struct SecretForm {
    pub id: String,
    pub label: String,
    pub kind: SecretKind,
    /// Password text OR path to a private key file on disk (or pasted PEM).
    pub value: String,
    pub passphrase: String,
    pub field: usize,
    pub browse_focused: bool,
    pub error: Option<String>,
}

impl SecretForm {
    pub const FIELD_COUNT: usize = 5;

    pub fn new() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            kind: SecretKind::Password,
            value: String::new(),
            passphrase: String::new(),
            field: 0,
            browse_focused: false,
            error: None,
        }
    }

    pub fn active_buf_mut(&mut self) -> Option<&mut String> {
        match self.field {
            0 => Some(&mut self.id),
            1 => Some(&mut self.label),
            2 => None, // kind toggle
            3 => Some(&mut self.value),
            4 => Some(&mut self.passphrase),
            _ => None,
        }
    }

    pub fn active_is_masked(&self) -> bool {
        self.field == 4 || (self.field == 3 && self.kind == SecretKind::Password)
    }

    pub fn active_buf(&self) -> Option<&str> {
        match self.field {
            0 => Some(&self.id),
            1 => Some(&self.label),
            2 => None,
            3 => Some(&self.value),
            4 => Some(&self.passphrase),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum SftpPromptKind {
    Mkdir,
    Rename { old_path: String },
    Chmod { path: String },
    GoPath,
    UploadPath,
    DownloadPath { remote_path: String },
    DeleteConfirm { path: String, is_dir: bool },
}

#[derive(Clone, Debug)]
pub enum FilePickerTarget {
    HostKeyFile(HostForm),
    SecretKeyFile { selected: usize, form: SecretForm },
    SftpUpload,
}

#[derive(Clone, Debug)]
pub struct FilePickerState {
    pub title: String,
    pub dir: PathBuf,
    pub entries: Vec<LocalEntry>,
    pub selected: usize, // 0 = "..", 1.. = visible entries
    pub show_hidden: bool,
    pub filter: String,
    pub filtering: bool,
    pub highlight_keys: bool,
    pub target: FilePickerTarget,
}

impl FilePickerState {
    pub fn open_for_key(title: impl Into<String>, current_path: &str, target: FilePickerTarget) -> Self {
        let start = resolve_start_dir(current_path, true);
        Self::new(title, start, true, true, target)
    }

    pub fn open_for_upload(current_path: &str, fallback_dir: &Path) -> Self {
        let start = if !current_path.trim().is_empty() {
            let p = expand_tilde(current_path.trim());
            if p.is_dir() {
                p
            } else if let Some(par) = p.parent()
                && par.is_dir()
            {
                par.to_path_buf()
            } else {
                fallback_dir.to_path_buf()
            }
        } else {
            fallback_dir.to_path_buf()
        };
        Self::new(" SELECT LOCAL FILE TO UPLOAD ", start, false, false, FilePickerTarget::SftpUpload)
    }

    pub fn new(
        title: impl Into<String>,
        dir: PathBuf,
        show_hidden: bool,
        highlight_keys: bool,
        target: FilePickerTarget,
    ) -> Self {
        let dir = if dir.is_dir() { dir } else { home_dir() };
        let entries = list_local_dir(&dir, show_hidden);
        let mut s = Self {
            title: title.into(),
            dir,
            entries,
            selected: 0,
            show_hidden,
            filter: String::new(),
            filtering: false,
            highlight_keys,
            target,
        };
        // Pre-select the first likely SSH key if present, otherwise first entry
        if highlight_keys
            && let Some(pos) = s.entries.iter().position(|e| is_likely_ssh_key(e, &s.dir))
        {
            s.selected = pos + 1;
        } else if !s.entries.is_empty() {
            s.selected = 1;
        }
        s
    }

    pub fn refresh(&mut self) {
        self.entries = list_local_dir(&self.dir, self.show_hidden);
        let max_row = self.visible().len();
        self.selected = self.selected.min(max_row);
    }

    pub fn set_dir(&mut self, dir: PathBuf) {
        if dir.is_dir() {
            self.dir = dir;
            self.filter.clear();
            self.filtering = false;
            self.entries = list_local_dir(&self.dir, self.show_hidden);
            self.selected = if !self.entries.is_empty() { 1 } else { 0 };
        }
    }

    pub fn go_parent(&mut self) {
        if let Some(p) = self.dir.parent().map(PathBuf::from) {
            self.set_dir(p);
        }
    }

    pub fn visible(&self) -> Vec<&LocalEntry> {
        let q = self.filter.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| q.is_empty() || e.name.to_lowercase().contains(&q))
            .collect()
    }
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        home_dir()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().join(rest)
    } else {
        PathBuf::from(raw)
    }
}

/// Formats a chosen path using `~/...` when under the user's home directory
/// so Git-synced `hosts/*.toml` key paths stay portable across machines.
pub fn portable_path(p: &Path) -> String {
    let home = home_dir();
    if let Ok(rel) = p.strip_prefix(&home) {
        format!("~/{}", rel.display())
    } else {
        p.to_string_lossy().to_string()
    }
}

fn resolve_start_dir(current_path: &str, prefer_ssh: bool) -> PathBuf {
    let trimmed = current_path.trim();
    if !trimmed.is_empty() {
        let p = expand_tilde(trimmed);
        if p.is_dir() {
            return p;
        }
        if let Some(par) = p.parent()
            && par.is_dir()
        {
            return par.to_path_buf();
        }
    }
    if prefer_ssh {
        let ssh_dir = home_dir().join(".ssh");
        if ssh_dir.is_dir() {
            return ssh_dir;
        }
    }
    home_dir()
}

pub fn is_likely_ssh_key(entry: &LocalEntry, dir: &Path) -> bool {
    if entry.is_dir {
        return false;
    }
    let name = entry.name.as_str();
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pub")
        || lower.starts_with("known_hosts")
        || lower == "config"
        || lower.starts_with("authorized_keys")
        || lower.ends_with(".bak")
    {
        return false;
    }
    if lower.ends_with(".pem") || lower.ends_with(".key") || lower.ends_with(".ppk") {
        return true;
    }
    let in_ssh = dir.file_name().and_then(|s| s.to_str()) == Some(".ssh");
    in_ssh || lower.starts_with("id_")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitStep {
    /// Remote URL + auto-sync (works with existing SSH keys / credential helper).
    Main,
    /// Paste a personal access token and validate it.
    Token,
    /// Search/list account repos, connect, or create a new private repo.
    Repos,
}

pub struct GitConfigState {
    pub remote: String,
    pub auto_sync: bool,
    pub status_line: String,
    pub step: GitStep,
    pub provider: GitProvider,
    /// Masked while rendered; never shown or copied in clear text.
    pub token: String,
    pub saved_token_available: bool,
    pub existing_auth_hint: Option<String>,
    pub account: String,
    pub repos: Vec<RemoteRepo>,
    pub repo_selected: usize,
    pub repo_filter: String,
    pub repo_scroll: usize,
    pub new_name: String,
    /// Focus index, per step:
    /// Main: 0=remote, 1=auto-sync, 2=token-setup, 3=save, 4=save&sync
    /// Token: 0=provider, 1=token, 2=use-saved, 3=validate
    /// Repos: 0=filter, 1=list, 2=new-name, 3=create
    pub field: usize,
    pub busy: Option<String>,
    pub error: Option<String>,
}

impl GitConfigState {
    pub fn max_field(&self) -> usize {
        match self.step {
            GitStep::Main => 4,
            GitStep::Token => 3,
            GitStep::Repos => 3,
        }
    }

    /// Filtered repo list as (original_index, repo) pairs for click mapping.
    pub fn filtered_repos(&self) -> Vec<(usize, &RemoteRepo)> {
        let needle = self.repo_filter.trim().to_ascii_lowercase();
        self.repos
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                needle.is_empty()
                    || r.full_name.to_ascii_lowercase().contains(&needle)
                    || r.description.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }
}

pub enum Modal {
    /// Legacy master-passphrase unlock (only for vaults created before TOTP).
    VaultUnlock {
        creating: bool,
        pass: String,
        confirm: String,
        focus_confirm: bool,
        error: Option<String>,
        pending_host_id: Option<String>,
    },
    /// First-run TOTP enrollment: shows the generated Base32 secret + URI and
    /// asks for a 6-digit code to confirm the authenticator is set up.
    VaultTotpSetup {
        secret: String,
        uri: String,
        /// QR matrix for the provisioning URI (row-major, true = dark module).
        qr: Vec<Vec<bool>>,
        code: String,
        error: Option<String>,
        pending_host_id: Option<String>,
    },
    /// Unlock a TOTP vault with a 6-digit code (plus the Base32 secret when
    /// no local secret is stored on this machine yet).
    VaultTotpUnlock {
        code: String,
        secret_input: String,
        need_secret: bool,
        focus_secret: bool,
        error: Option<String>,
        pending_host_id: Option<String>,
    },
    /// View/copy the local TOTP secret & QR code for setting up another PC,
    /// and opt in/out of syncing a passphrase-encrypted copy in the repo.
    VaultTotpBackup {
        secret: String,
        uri: String,
        qr: Vec<Vec<bool>>,
        synced: bool,
    },
    /// Set/change the sync passphrase protecting the synced TOTP secret copy.
    TotpSyncPassphrase {
        pass: String,
        confirm: String,
        focus_confirm: bool,
        error: Option<String>,
    },
    HostEditor(HostForm),
    SecretPicker(SecretPickerState),
    SecretManager {
        selected: usize,
        creating: Option<SecretForm>,
    },
    FilePicker(FilePickerState),
    HostKeyVerify(HostKeyChallenge),
    AuthInput {
        challenge: AuthChallenge,
        input: String,
    },
    SftpPrompt {
        kind: SftpPromptKind,
        input: String,
        browse_focused: bool,
    },
    QuickEditor {
        tab_id: u64,
        remote_path: String,
        lines: Vec<String>,
        row: usize,
        col: usize,
        scroll: usize,
        dirty: bool,
    },
    GitConfig(GitConfigState),
    GitConflict {
        files: Vec<String>,
        selected: usize,
        diff: String,
    },
    Settings {
        selected: usize,
    },
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalClick {
    Close,
    VaultField(bool),
    VaultSubmit,
    VaultTotpFocus(bool),
    VaultTotpToggleSecret,
    VaultTotpCopySecret,
    VaultTotpCopyUri,
    VaultTotpSyncSecret,
    VaultTotpRemoveSynced,
    TotpSyncPassFocus(bool),
    TotpSyncPassSubmit,
    HostField(usize),
    HostCycleAuth(i32),
    HostBrowseKey,
    HostBrowseSecret,
    HostSyncKeyToVault,
    HostSave,
    SecretPickerRow(usize),
    SecretPickerSelect,
    SecretRow(usize),
    SecretAdd,
    SecretDelete,
    SecretUnlock,
    SecretSyncLocalKeys,
    SecretTotpBackup,
    SecretFormField(usize),
    SecretToggleKind,
    SecretBrowseKey,
    SecretSave,
    SecretBack,
    HostKeyAccept(bool),
    AuthSubmit,
    SftpPromptInput,
    SftpPromptSubmit,
    SftpPromptBrowse,
    SftpDeleteConfirm(bool),
    QuickEditorCell { row: usize, col: usize },
    QuickEditorSave,
    QuickEditorCopy,
    QuickEditorPaste,
    GitConfigField(usize),
    GitConfigToggleAutoSync,
    GitConfigSave,
    GitConfigSaveAndSync,
    GitOpenTokenWizard,
    GitProviderCycle(i32),
    GitUseSavedToken,
    GitValidateToken,
    GitRepoRow(usize),
    GitRepoConnect,
    GitRepoCreate,
    GitWizardBack,
    GitConflictRow(usize),
    GitConflictKeepLocal,
    GitConflictTakeRemote,
    GitConflictAbort,
    SettingsRow(usize),
    FilePickerJumpSsh,
    FilePickerJumpHome,
    FilePickerUp,
    FilePickerToggleHidden,
    FilePickerFilter,
    FilePickerRow(usize),
    FilePickerSelect,
}

#[derive(Clone, Debug, Default)]
pub struct ModalLayout {
    pub popup: Rect,
    pub list_rect: Rect,
    pub hits: Vec<(Rect, ModalClick)>,
}

impl ModalLayout {
    fn push_button_row(&mut self, area: Rect, buttons: &[(&str, ModalClick)]) -> Line<'static> {
        let mut spans = Vec::with_capacity(buttons.len() * 2);
        let mut x = area.x;
        for (idx, (label, act)) in buttons.iter().enumerate() {
            if idx > 0 {
                spans.push(Span::raw("  "));
                x = x.saturating_add(2);
            }
            let w = label.chars().count() as u16;
            self.hits.push((Rect::new(x, area.y, w, 1), *act));
            spans.push(Span::raw((*label).to_string()));
            x = x.saturating_add(w);
        }
        Line::from(spans)
    }
}

pub fn centered_rect(width_pct: u16, height: u16, r: Rect) -> Rect {
    let max_w = r.width.saturating_sub(2);
    let max_h = r.height.saturating_sub(2);
    let w = if max_w == 0 {
        r.width
    } else {
        let desired = ((r.width as u32 * width_pct as u32) / 100) as u16;
        desired.max(44u16.min(max_w)).min(max_w)
    };
    let h = if max_h == 0 {
        r.height
    } else {
        height.max(6u16.min(max_h)).min(max_h)
    };
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn render_button_bar(
    f: &mut Frame,
    area: Rect,
    layout: &mut ModalLayout,
    buttons: &[(&str, ModalClick, bool)],
    theme: &Theme,
) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let mut spans = Vec::with_capacity(buttons.len() * 2);
    let mut x = area.x;
    for (idx, (label, act, primary)) in buttons.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", theme.base()));
            x = x.saturating_add(2);
        }
        let w = label.chars().count() as u16;
        if x < area.x + area.width {
            let clamped_w = w.min((area.x + area.width).saturating_sub(x));
            layout.hits.push((Rect::new(x, area.y, clamped_w, 1), *act));
        }
        let st = if *primary { theme.accent() } else { theme.dimmed() };
        spans.push(Span::styled((*label).to_string(), st));
        x = x.saturating_add(w);
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

pub fn render_modal(
    f: &mut Frame,
    area: Rect,
    modal: &Modal,
    theme: &Theme,
    cfg: &Config,
    secrets: &[SecretInfo],
    vault_unlocked: bool,
) -> ModalLayout {
    let mut layout = ModalLayout::default();
    if area.width < 4 || area.height < 4 {
        return layout;
    }
    match modal {
        Modal::VaultUnlock { creating, pass, confirm, focus_confirm, error, .. } => {
            let popup = centered_rect(54, if *creating { 13 } else { 11 }, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let title = if *creating {
                " INITIALIZE ENCRYPTED VAULT "
            } else {
                " UNLOCK VAULT (LEGACY PASSPHRASE) "
            };
            let block = Block::default()
                .title(title)
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(1)])
                .split(inner);

            let mut lines = vec![
                Line::from(Span::styled(
                    if *creating {
                        "Set a master passphrase (Argon2id + XChaCha20-Poly1305):"
                    } else {
                        "Legacy vault: enter master passphrase to decrypt secrets:"
                    },
                    theme.base(),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Passphrase: ", if !*focus_confirm { theme.accent() } else { theme.dimmed() }),
                    Span::styled("*".repeat(pass.len()), theme.base()),
                    Span::styled(if !*focus_confirm { "_" } else { "" }, theme.accent()),
                ]),
            ];
            layout.hits.push((Rect::new(chunks[0].x, chunks[0].y + 2, chunks[0].width, 1), ModalClick::VaultField(false)));
            if *creating {
                lines.push(Line::from(vec![
                    Span::styled("Confirm:    ", if *focus_confirm { theme.accent() } else { theme.dimmed() }),
                    Span::styled("*".repeat(confirm.len()), theme.base()),
                    Span::styled(if *focus_confirm { "_" } else { "" }, theme.accent()),
                ]));
                layout.hits.push((Rect::new(chunks[0].x, chunks[0].y + 3, chunks[0].width, 1), ModalClick::VaultField(true)));
            }
            if let Some(err) = error {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(format!("! {err}"), theme.error())));
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[("[Enter] Unlock", ModalClick::VaultSubmit, true), ("[Esc] Cancel", ModalClick::Close, false)],
                theme,
            );
        }

        Modal::VaultTotpSetup { secret, uri, qr, code, error, .. } => {
            let max_w = area.width.saturating_sub(2);
            let max_h = area.height.saturating_sub(2);
            let n = qr.len();
            let err_rows = u16::from(error.is_some());
            // Fixed inner rows: intro, secret, code, buttons.
            let fixed_rows: u16 = 4;
            let qr_rows_for = |qz: usize| (n + 2 * qz + 1) / 2;
            let inner_max = max_h.saturating_sub(2);
            let mut qz = 4usize;
            while qz > 2 && fixed_rows + err_rows + qr_rows_for(qz) as u16 > inner_max {
                qz -= 1;
            }
            let qr_rows = if n > 0 { qr_rows_for(qz) } else { 0 };
            let qr_width = n + 2 * qz;
            let qr_fits = n > 0
                && fixed_rows + err_rows + qr_rows as u16 <= inner_max
                && (qr_width as u16).saturating_add(2) <= max_w;

            if qr_fits {
                let inner_h = fixed_rows + err_rows + qr_rows as u16;
                let need_w = (qr_width as u16).saturating_add(6);
                let desired_w = ((area.width as u32 * 70) / 100).max(44) as u16;
                let popup_w = desired_w.max(need_w).min(max_w);
                let popup_h = (inner_h + 2).min(max_h);
                let popup = Rect::new(
                    area.x + (area.width - popup_w) / 2,
                    area.y + (area.height - popup_h) / 2,
                    popup_w,
                    popup_h,
                );
                layout.popup = popup;
                f.render_widget(Clear, popup);
                let block = Block::default()
                    .title(" INITIALIZE TOTP VAULT ")
                    .title_style(theme.title(true))
                    .borders(Borders::ALL)
                    .border_style(theme.border(true))
                    .style(theme.base());
                let inner = block.inner(popup);
                f.render_widget(block, popup);

                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(1),
                        Constraint::Length(qr_rows as u16),
                        Constraint::Length(1),
                        Constraint::Length(1),
                        Constraint::Length(err_rows),
                        Constraint::Length(1),
                    ])
                    .split(inner);

                f.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        "Scan with your authenticator app:",
                        theme.base(),
                    )))
                    .alignment(Alignment::Center),
                    chunks[0],
                );
                f.render_widget(
                    Paragraph::new(qr_lines(qr, qz)).alignment(Alignment::Center),
                    chunks[1],
                );
                f.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled("Secret: ", theme.dimmed()),
                        Span::styled(grouped_secret(secret), theme.accent().add_modifier(Modifier::BOLD)),
                    ]))
                    .alignment(Alignment::Center),
                    chunks[2],
                );
                f.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled("Enter 6-digit code: ", theme.accent()),
                        Span::styled(code.as_str(), theme.base()),
                        Span::styled("_", theme.accent()),
                    ]))
                    .alignment(Alignment::Center),
                    chunks[3],
                );
                if let Some(err) = error {
                    f.render_widget(
                        Paragraph::new(Line::from(Span::styled(
                            truncate_right_str(&format!("! {err}"), chunks[4].width as usize),
                            theme.error(),
                        )))
                        .alignment(Alignment::Center),
                        chunks[4],
                    );
                }
                render_button_bar(
                    f,
                    chunks[5],
                    &mut layout,
                    &[
                        ("[Enter] Create & Unlock", ModalClick::VaultSubmit, true),
                        ("[Ctrl+C] Copy Secret", ModalClick::VaultTotpCopySecret, false),
                        ("[Ctrl+U] Copy URI", ModalClick::VaultTotpCopyUri, false),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else {
                // Tiny terminal: show the provisioning URI instead of the QR.
                let popup = centered_rect(76, 13.min(max_h), area);
                layout.popup = popup;
                f.render_widget(Clear, popup);
                let block = Block::default()
                    .title(" INITIALIZE TOTP VAULT ")
                    .title_style(theme.title(true))
                    .borders(Borders::ALL)
                    .border_style(theme.border(true))
                    .style(theme.base());
                let inner = block.inner(popup);
                f.render_widget(block, popup);

                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(4), Constraint::Length(1)])
                    .split(inner);

                let mut lines = vec![
                    Line::from(Span::styled(
                        "Add this secret to your authenticator app:",
                        theme.base(),
                    )),
                    Line::from(vec![
                        Span::styled("  Secret : ", theme.dimmed()),
                        Span::styled(grouped_secret(secret), theme.accent().add_modifier(Modifier::BOLD)),
                    ]),
                    Line::from(vec![
                        Span::styled("  URI    : ", theme.dimmed()),
                        Span::styled(
                            truncate_right_str(uri, chunks[0].width.saturating_sub(11) as usize),
                            theme.dimmed(),
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled("Enter 6-digit code: ", theme.accent()),
                        Span::styled(code.as_str(), theme.base()),
                        Span::styled("_", theme.accent()),
                    ]),
                ];
                if let Some(err) = error {
                    lines.push(Line::from(Span::styled(format!("! {err}"), theme.error())));
                }
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        ("[Enter] Create & Unlock", ModalClick::VaultSubmit, true),
                        ("[Ctrl+C] Copy Secret", ModalClick::VaultTotpCopySecret, false),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::VaultTotpBackup { secret, uri, qr, synced } => {
            let max_w = area.width.saturating_sub(2);
            let max_h = area.height.saturating_sub(2);
            let n = qr.len();
            let fixed_rows: u16 = 4;
            let qr_rows_for = |qz: usize| (n + 2 * qz + 1) / 2;
            let inner_max = max_h.saturating_sub(2);
            let mut qz = 4usize;
            while qz > 2 && fixed_rows + qr_rows_for(qz) as u16 > inner_max {
                qz -= 1;
            }
            let qr_rows = if n > 0 { qr_rows_for(qz) } else { 0 };
            let qr_width = n + 2 * qz;
            let qr_fits = n > 0
                && fixed_rows + qr_rows as u16 <= inner_max
                && (qr_width as u16).saturating_add(2) <= max_w;

            if qr_fits {
                let inner_h = fixed_rows + qr_rows as u16;
                let need_w = (qr_width as u16).saturating_add(6);
                let desired_w = ((area.width as u32 * 70) / 100).max(56) as u16;
                let popup_w = desired_w.max(need_w).min(max_w);
                let popup_h = (inner_h + 2).min(max_h);
                let popup = Rect::new(
                    area.x + (area.width - popup_w) / 2,
                    area.y + (area.height - popup_h) / 2,
                    popup_w,
                    popup_h,
                );
                layout.popup = popup;
                f.render_widget(Clear, popup);
                let block = Block::default()
                    .title(" TOTP BACKUP / LINK ANOTHER PC ")
                    .title_style(theme.title(true))
                    .borders(Borders::ALL)
                    .border_style(theme.border(true))
                    .style(theme.base());
                let inner = block.inner(popup);
                f.render_widget(block, popup);

                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(1),
                        Constraint::Length(qr_rows as u16),
                        Constraint::Length(1),
                        Constraint::Length(1),
                        Constraint::Length(1),
                    ])
                    .split(inner);
                f.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        "Enter this Base32 secret (or scan QR) once on any new PC:",
                        theme.base(),
                    )))
                    .alignment(Alignment::Center),
                    chunks[0],
                );
                f.render_widget(Paragraph::new(qr_lines(qr, qz)).alignment(Alignment::Center), chunks[1]);
                f.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled("Secret: ", theme.dimmed()),
                        Span::styled(grouped_secret(secret), theme.accent().add_modifier(Modifier::BOLD)),
                    ]))
                    .alignment(Alignment::Center),
                    chunks[2],
                );
                let sync_status = if *synced {
                    "Synced copy: totp.secret.enc in vault repo (new PCs enter the sync passphrase)"
                } else {
                    "Synced copy: none — press s to sync this secret via Git (keep repo private!)"
                };
                f.render_widget(
                    Paragraph::new(Line::from(Span::styled(sync_status, theme.dimmed())))
                        .alignment(Alignment::Center),
                    chunks[3],
                );
                render_button_bar(
                    f,
                    chunks[4],
                    &mut layout,
                    &[
                        ("[Ctrl+C] Copy Secret", ModalClick::VaultTotpCopySecret, true),
                        ("[Ctrl+U] Copy URI", ModalClick::VaultTotpCopyUri, false),
                        ("[s] Sync to Git", ModalClick::VaultTotpSyncSecret, false),
                        ("[x] Remove Sync", ModalClick::VaultTotpRemoveSynced, false),
                        ("[Esc] Back", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else {
                let popup = centered_rect(76, 11.min(max_h), area);
                layout.popup = popup;
                f.render_widget(Clear, popup);
                let block = Block::default()
                    .title(" TOTP BACKUP / LINK ANOTHER PC ")
                    .title_style(theme.title(true))
                    .borders(Borders::ALL)
                    .border_style(theme.border(true))
                    .style(theme.base());
                let inner = block.inner(popup);
                f.render_widget(block, popup);
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(4), Constraint::Length(1)])
                    .split(inner);
                let lines = vec![
                    Line::from(Span::styled(
                        "Enter this Base32 secret once on any new PC after Git sync:",
                        theme.base(),
                    )),
                    Line::from(vec![
                        Span::styled("  Secret : ", theme.dimmed()),
                        Span::styled(grouped_secret(secret), theme.accent().add_modifier(Modifier::BOLD)),
                    ]),
                    Line::from(vec![
                        Span::styled("  URI    : ", theme.dimmed()),
                        Span::styled(
                            truncate_right_str(uri, chunks[0].width.saturating_sub(11) as usize),
                            theme.dimmed(),
                        ),
                    ]),
                    Line::from(Span::styled(
                        if *synced {
                            "  Synced : totp.secret.enc present in vault repo (passphrase-protected)"
                        } else {
                            "  Synced : none — press s to sync this secret via Git"
                        },
                        theme.dimmed(),
                    )),
                ];
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        ("[Ctrl+C] Copy Secret", ModalClick::VaultTotpCopySecret, true),
                        ("[Ctrl+U] Copy URI", ModalClick::VaultTotpCopyUri, false),
                        ("[s] Sync to Git", ModalClick::VaultTotpSyncSecret, false),
                        ("[x] Remove Sync", ModalClick::VaultTotpRemoveSynced, false),
                        ("[Esc] Back", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::TotpSyncPassphrase { pass, confirm, focus_confirm, error } => {
            let popup = centered_rect(56, 13, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" SYNC TOTP SECRET TO GIT ")
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(1)])
                .split(inner);

            let mut lines = vec![
                Line::from(Span::styled(
                    "Set a passphrase protecting the synced TOTP secret (totp.secret.enc):",
                    theme.base(),
                )),
                Line::from(Span::styled(
                    "New PCs enter it once at unlock. It is never stored anywhere.",
                    theme.dimmed(),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Passphrase: ", if !*focus_confirm { theme.accent() } else { theme.dimmed() }),
                    Span::styled("*".repeat(pass.len()), theme.base()),
                    Span::styled(if !*focus_confirm { "_" } else { "" }, theme.accent()),
                ]),
            ];
            layout.hits.push((Rect::new(chunks[0].x, chunks[0].y + 3, chunks[0].width, 1), ModalClick::TotpSyncPassFocus(false)));
            lines.push(Line::from(vec![
                Span::styled("Confirm:    ", if *focus_confirm { theme.accent() } else { theme.dimmed() }),
                Span::styled("*".repeat(confirm.len()), theme.base()),
                Span::styled(if *focus_confirm { "_" } else { "" }, theme.accent()),
            ]));
            layout.hits.push((Rect::new(chunks[0].x, chunks[0].y + 4, chunks[0].width, 1), ModalClick::TotpSyncPassFocus(true)));
            if let Some(err) = error {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(format!("! {err}"), theme.error())));
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[("[Enter] Sync Secret", ModalClick::TotpSyncPassSubmit, true), ("[Esc] Cancel", ModalClick::Close, false)],
                theme,
            );
        }

        Modal::VaultTotpUnlock { code, secret_input, need_secret, focus_secret, error, .. } => {
            let popup = centered_rect(76, if *need_secret { 14 } else { 10 }, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" UNLOCK VAULT (TOTP) ")
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(5), Constraint::Length(1)])
                .split(inner);

            let intro = if *need_secret {
                "Enter sync passphrase (or Base32 secret / otpauth:// URI) once on this PC, then code:"
            } else {
                "Enter the 6-digit code from your authenticator:"
            };
            let mut lines = vec![
                Line::from(Span::styled(truncate_right_str(intro, chunks[0].width as usize), theme.base())),
                Line::from(""),
            ];
            if *need_secret {
                let sec_row = idx_line(&lines);
                let max_sec = chunks[0].width.saturating_sub(15) as usize;
                let sec_disp = truncate_left_str(secret_input.as_str(), max_sec.max(8));
                lines.push(Line::from(vec![
                    Span::styled(
                        "TOTP Secret: ",
                        if *focus_secret { theme.accent() } else { theme.dimmed() },
                    ),
                    Span::styled(sec_disp, theme.base()),
                    Span::styled(if *focus_secret { "_" } else { "" }, theme.accent()),
                ]));
                layout.hits.push((
                    Rect::new(chunks[0].x, chunks[0].y + sec_row, chunks[0].width, 1),
                    ModalClick::VaultTotpFocus(true),
                ));
                lines.push(Line::from(Span::styled(
                    truncate_right_str(
                        "  (sync passphrase, Base32 backup, or otpauth:// URI; then stored locally)",
                        chunks[0].width as usize,
                    ),
                    theme.dimmed(),
                )));
                lines.push(Line::from(""));
            }
            let code_row = idx_line(&lines);
            lines.push(Line::from(vec![
                Span::styled(
                    "TOTP Code  : ",
                    if !*focus_secret { theme.accent() } else { theme.dimmed() },
                ),
                Span::styled(code.as_str(), theme.base()),
                Span::styled(if !*focus_secret { "_" } else { "" }, theme.accent()),
            ]));
            layout.hits.push((
                Rect::new(chunks[0].x, chunks[0].y + code_row, chunks[0].width, 1),
                ModalClick::VaultTotpFocus(false),
            ));
            if !*need_secret {
                lines.push(Line::from(Span::styled(
                    "  (using the TOTP secret stored locally on this machine)",
                    theme.dimmed(),
                )));
            }
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(format!("! {err}"), theme.error())));
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
            if *need_secret {
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[("[Enter] Unlock", ModalClick::VaultSubmit, true), ("[Esc] Cancel", ModalClick::Close, false)],
                    theme,
                );
            } else {
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        ("[Enter] Unlock", ModalClick::VaultSubmit, true),
                        ("[F2] Enter Secret", ModalClick::VaultTotpToggleSecret, false),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::HostEditor(form) => {
            let popup = centered_rect(72, 19, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let title = if form.original_id.is_some() { " EDIT HOST " } else { " NEW HOST " };
            let block = Block::default()
                .title(title)
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(11), Constraint::Length(2), Constraint::Length(1)])
                .split(inner);

            let val_label = match form.auth_idx {
                1 => "Secret ID ",
                2 => "Key Path  ",
                4 => "Password  ",
                5 => "Key / PEM ",
                _ => "Auth Arg  ",
            };
            let auth_val_disp: String = if form.auth_idx == 4 {
                "*".repeat(form.auth_value.chars().count())
            } else if form.auth_idx == 5 && form.auth_value.contains('\n') {
                format!("<PEM pasted: {} bytes>", form.auth_value.len())
            } else {
                form.auth_value.clone()
            };
            let pass_disp = "*".repeat(form.key_passphrase.chars().count());
            let mut rows: Vec<(&str, String)> = vec![
                ("Name      ", form.name.clone()),
                ("Group     ", form.group.clone()),
                ("Host / IP ", form.host.clone()),
                ("Port      ", form.port.clone()),
                ("User      ", form.user.clone()),
                ("Auth Mode ", form.auth_label().to_string()),
                (val_label, auth_val_disp),
            ];
            if form.auth_idx == 5 {
                rows.push(("Key Pass  ", pass_disp));
            }
            rows.push(("Jump Host ", form.jump_host.clone()));
            rows.push(("SFTP Dir  ", form.sftp_dir.clone()));
            rows.push(("Notes     ", form.notes.clone()));

            let has_browse = matches!(form.auth_idx, 1 | 2 | 5);
            let mut lines = Vec::with_capacity(rows.len());
            for (i, (k, v)) in rows.iter().enumerate() {
                let row_y = chunks[0].y + i as u16;
                let active = i == form.field;
                let marker = if active { "> " } else { "  " };
                let ks = if active { theme.accent() } else { theme.dimmed() };
                let vs = if active { theme.selected() } else { theme.base() };
                let cursor = if active && i != 5 { "_" } else { "" };

                if i == 5 {
                    let row_rect = Rect::new(chunks[0].x, row_y, chunks[0].width, 1);
                    layout.hits.push((row_rect, ModalClick::HostCycleAuth(1)));
                    lines.push(Line::from(vec![
                        Span::styled(marker, ks),
                        Span::styled(*k, ks),
                        Span::styled(": ", theme.dimmed()),
                        Span::styled(format!("< {v} >"), vs),
                        Span::styled("  (click or ←/→)", theme.dimmed()),
                    ]));
                } else if i == 6 && has_browse {
                    let on_browse = active && form.browse_focused;
                    let (browse_lbl, browse_click) = if form.auth_idx == 1 {
                        ("[ Search Vault ]", ModalClick::HostBrowseSecret)
                    } else {
                        ("[ Browse... ]", ModalClick::HostBrowseKey)
                    };
                    let browse_w = browse_lbl.chars().count() as u16;
                    let prefix_len = 2 + k.chars().count() + 2;
                    let val_cursor = if active && !on_browse { "_" } else { "" };
                    let val_str = format!("{v}{val_cursor}");
                    let browse_x = chunks[0].x + (prefix_len + val_str.chars().count() + 2) as u16;
                    let right_edge = chunks[0].x + chunks[0].width;
                    let actual_bx = browse_x.min(right_edge.saturating_sub(browse_w));
                    // Register the action button FIRST so hit-testing hits it before the row
                    if actual_bx + browse_w <= right_edge {
                        layout.hits.push((Rect::new(actual_bx, row_y, browse_w, 1), browse_click));
                    }
                    layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::HostField(i)));
                    let max_val = actual_bx.saturating_sub(chunks[0].x + prefix_len as u16 + 2) as usize;
                    let shown_val = truncate_left_str(&val_str, max_val.max(8));
                    let gap = actual_bx
                        .saturating_sub(chunks[0].x + prefix_len as u16 + shown_val.chars().count() as u16)
                        .max(1) as usize;
                    let val_style = if active && !on_browse { theme.selected() } else { theme.base() };
                    let browse_style = if on_browse {
                        theme.selected().add_modifier(Modifier::BOLD)
                    } else {
                        theme.accent().add_modifier(Modifier::BOLD)
                    };
                    lines.push(Line::from(vec![
                        Span::styled(marker, ks),
                        Span::styled(*k, ks),
                        Span::styled(": ", theme.dimmed()),
                        Span::styled(shown_val, val_style),
                        Span::styled(" ".repeat(gap), theme.base()),
                        Span::styled(browse_lbl, browse_style),
                    ]));
                } else {
                    layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::HostField(i)));
                    lines.push(Line::from(vec![
                        Span::styled(marker, ks),
                        Span::styled(*k, ks),
                        Span::styled(": ", theme.dimmed()),
                        Span::styled(format!("{v}{cursor}"), vs),
                    ]));
                }
            }
            f.render_widget(Paragraph::new(lines), chunks[0]);

            if let Some(err) = &form.error {
                f.render_widget(
                    Paragraph::new(vec![Line::from(""), Line::from(Span::styled(format!("! {err}"), theme.error()))]),
                    chunks[1],
                );
            } else {
                let hint = match form.auth_idx {
                    1 => "F2 or Enter opens Vault Secret Search | Ctrl+V Paste | Ctrl+C Copy",
                    2 => "WARNING: Local path is NOT synced to Git. Use [Sync Key to Vault]!",
                    4 | 5 => "Encrypted in Vault & synced via Git | Ctrl+V Paste | Ctrl+S Save",
                    _ => "Ctrl+V Paste | Ctrl+C Copy | Click any field",
                };
                f.render_widget(
                    Paragraph::new(vec![Line::from(""), Line::from(Span::styled(hint, theme.dimmed()))]),
                    chunks[1],
                );
            }

            if form.auth_idx == 2 {
                render_button_bar(
                    f,
                    chunks[2],
                    &mut layout,
                    &[
                        ("[Ctrl+S] Save", ModalClick::HostSave, true),
                        ("[Ctrl+O] Browse Key", ModalClick::HostBrowseKey, true),
                        ("[Sync Key to Vault]", ModalClick::HostSyncKeyToVault, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else if form.auth_idx == 5 {
                render_button_bar(
                    f,
                    chunks[2],
                    &mut layout,
                    &[
                        ("[Ctrl+S] Encrypt & Save", ModalClick::HostSave, true),
                        ("[Ctrl+O] Browse Key", ModalClick::HostBrowseKey, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else if form.auth_idx == 1 {
                render_button_bar(
                    f,
                    chunks[2],
                    &mut layout,
                    &[
                        ("[Ctrl+S] Save", ModalClick::HostSave, true),
                        ("[F2] Search Vault", ModalClick::HostBrowseSecret, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else {
                render_button_bar(
                    f,
                    chunks[2],
                    &mut layout,
                    &[
                        ("[Ctrl+S] Save", ModalClick::HostSave, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::SecretManager { selected, creating } => {
            let popup = centered_rect(68, 17, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let title = if creating.is_some() {
                " NEW ENCRYPTED SECRET "
            } else {
                " VAULT CREDENTIALS (ENCRYPTED IN GIT) "
            };
            let block = Block::default()
                .title(title)
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            if let Some(sf) = creating {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(6), Constraint::Length(2), Constraint::Length(1)])
                    .split(inner);
                let kind_str = match sf.kind {
                    SecretKind::Password => "Password",
                    SecretKind::PrivateKey => "Private Key (file path or PEM)",
                };
                let val_disp = if sf.kind == SecretKind::Password {
                    "*".repeat(sf.value.len())
                } else if sf.value.contains('\n') {
                    format!("<PEM pasted: {} bytes>", sf.value.len())
                } else {
                    sf.value.clone()
                };
                let pass_disp = "*".repeat(sf.passphrase.len());
                let rows = [
                    ("Secret ID  ", sf.id.as_str()),
                    ("Label      ", sf.label.as_str()),
                    ("Kind       ", kind_str),
                    (
                        if sf.kind == SecretKind::Password { "Password   " } else { "Key File   " },
                        val_disp.as_str(),
                    ),
                    ("Key Pass   ", pass_disp.as_str()),
                ];
                let mut lines = Vec::new();
                for (i, (k, v)) in rows.iter().enumerate() {
                    let row_y = chunks[0].y + i as u16;
                    let active = i == sf.field;
                    let ks = if active { theme.accent() } else { theme.dimmed() };
                    let vs = if active { theme.selected() } else { theme.base() };
                    let cur = if active && i != 2 { "_" } else { "" };

                    if i == 2 {
                        layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::SecretToggleKind));
                        lines.push(Line::from(vec![
                            Span::styled(if active { "> " } else { "  " }, ks),
                            Span::styled(*k, ks),
                            Span::styled(": ", theme.dimmed()),
                            Span::styled(format!("< {v} >"), vs),
                        ]));
                    } else if i == 3 && sf.kind == SecretKind::PrivateKey {
                        let on_browse = active && sf.browse_focused;
                        let browse_lbl = "[ Browse... ]";
                        let browse_w = browse_lbl.chars().count() as u16;
                        let prefix_len = 2 + k.chars().count() + 2;
                        let val_cur = if active && !on_browse { "_" } else { "" };
                        let val_str = format!("{v}{val_cur}");
                        let right_edge = chunks[0].x + chunks[0].width;
                        let actual_bx = (chunks[0].x + (prefix_len + val_str.chars().count() + 2) as u16)
                            .min(right_edge.saturating_sub(browse_w));
                        if actual_bx + browse_w <= right_edge {
                            layout.hits.push((Rect::new(actual_bx, row_y, browse_w, 1), ModalClick::SecretBrowseKey));
                        }
                        layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::SecretFormField(i)));
                        let max_val = actual_bx.saturating_sub(chunks[0].x + prefix_len as u16 + 2) as usize;
                        let shown_val = truncate_left_str(&val_str, max_val.max(8));
                        let gap = actual_bx
                            .saturating_sub(chunks[0].x + prefix_len as u16 + shown_val.chars().count() as u16)
                            .max(1) as usize;
                        let val_style = if active && !on_browse { theme.selected() } else { theme.base() };
                        let browse_style = if on_browse {
                            theme.selected().add_modifier(Modifier::BOLD)
                        } else {
                            theme.accent().add_modifier(Modifier::BOLD)
                        };
                        lines.push(Line::from(vec![
                            Span::styled(if active { "> " } else { "  " }, ks),
                            Span::styled(*k, ks),
                            Span::styled(": ", theme.dimmed()),
                            Span::styled(shown_val, val_style),
                            Span::styled(" ".repeat(gap), theme.base()),
                            Span::styled(browse_lbl, browse_style),
                        ]));
                    } else {
                        layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::SecretFormField(i)));
                        lines.push(Line::from(vec![
                            Span::styled(if active { "> " } else { "  " }, ks),
                            Span::styled(*k, ks),
                            Span::styled(": ", theme.dimmed()),
                            Span::styled(format!("{v}{cur}"), vs),
                        ]));
                    }
                }
                f.render_widget(Paragraph::new(lines), chunks[0]);
                if let Some(err) = &sf.error {
                    f.render_widget(Paragraph::new(Span::styled(format!("! {err}"), theme.error())), chunks[1]);
                } else {
                    f.render_widget(
                        Paragraph::new(Span::styled("Ctrl+V pastes password or PEM key", theme.dimmed())),
                        chunks[1],
                    );
                }
                if sf.kind == SecretKind::PrivateKey {
                    render_button_bar(
                        f,
                        chunks[2],
                        &mut layout,
                        &[
                            ("[Ctrl+S] Encrypt & Save", ModalClick::SecretSave, true),
                            ("[Ctrl+O] Browse Key", ModalClick::SecretBrowseKey, true),
                            ("[Esc] Back", ModalClick::SecretBack, false),
                        ],
                        theme,
                    );
                } else {
                    render_button_bar(
                        f,
                        chunks[2],
                        &mut layout,
                        &[
                            ("[Ctrl+S] Encrypt & Save", ModalClick::SecretSave, true),
                            ("[Esc] Back", ModalClick::SecretBack, false),
                        ],
                        theme,
                    );
                }
            } else {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)])
                    .split(inner);
                layout.list_rect = chunks[1];
                let lock_line = if vault_unlocked {
                    Span::styled("Vault: UNLOCKED (XChaCha20-Poly1305 ready)", theme.accent())
                } else {
                    Span::styled("Vault: LOCKED (click [u] Unlock before adding secrets)", theme.error())
                };
                f.render_widget(Paragraph::new(Line::from(lock_line)), chunks[0]);
                let items: Vec<ListItem> = if secrets.is_empty() {
                    vec![ListItem::new(Span::styled("  (no encrypted secrets yet — click [a] Add Secret)", theme.dimmed()))]
                } else {
                    secrets
                        .iter()
                        .enumerate()
                        .take(chunks[1].height as usize)
                        .map(|(i, s)| {
                            layout.hits.push((
                                Rect::new(chunks[1].x, chunks[1].y + i as u16, chunks[1].width, 1),
                                ModalClick::SecretRow(i),
                            ));
                            let tag = match s.kind {
                                SecretKind::Password => "[PASS]",
                                SecretKind::PrivateKey => "[KEY ]",
                            };
                            let st = if i == *selected { theme.selected() } else { theme.base() };
                            ListItem::new(Line::from(Span::styled(
                                format!(" {tag} {:<18} {}", s.id, s.label),
                                st,
                            )))
                        })
                        .collect()
                };
                f.render_widget(List::new(items).style(theme.base()), chunks[1]);
                render_button_bar(
                    f,
                    chunks[2],
                    &mut layout,
                    &[
                        ("[a] Add Secret", ModalClick::SecretAdd, true),
                        ("[d] Delete", ModalClick::SecretDelete, false),
                        ("[u] Unlock", ModalClick::SecretUnlock, !vault_unlocked),
                        ("[s] Sync Keys", ModalClick::SecretSyncLocalKeys, false),
                        ("[t] TOTP Backup", ModalClick::SecretTotpBackup, false),
                        ("[Esc] Close", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::SecretPicker(st) => {
            let popup = centered_rect(74, area.height.saturating_sub(6).clamp(14, 18), area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" SELECT VAULT SECRET ")
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1), // search input
                    Constraint::Length(1), // vault status / hint
                    Constraint::Min(4),    // secret list
                    Constraint::Length(1), // action buttons
                ])
                .split(inner);
            layout.list_rect = chunks[2];

            let filtered = st.filtered(secrets);
            let sel = st.selected.min(filtered.len().saturating_sub(1));
            let search_line = Line::from(vec![
                Span::styled(" Search: ", theme.accent()),
                Span::styled(st.query.as_str(), theme.base()),
                Span::styled("_", theme.accent()),
                Span::styled(
                    format!("   {}/{}", if filtered.is_empty() { 0 } else { sel + 1 }, filtered.len()),
                    theme.dimmed(),
                ),
            ]);
            f.render_widget(Paragraph::new(search_line), chunks[0]);

            let (hint, hint_style) = if secrets.is_empty() {
                (
                    " Vault has no secrets yet. Add one from [k] Vault Secrets first.",
                    theme.dimmed(),
                )
            } else if !vault_unlocked {
                (
                    " Vault: LOCKED - you can select an ID now; unlock before connecting.",
                    theme.dimmed(),
                )
            } else {
                (
                    " Vault: UNLOCKED - type to filter by ID or label, Up/Down and Enter to use.",
                    theme.accent(),
                )
            };
            f.render_widget(Paragraph::new(Span::styled(hint, hint_style)), chunks[1]);

            let list_h = chunks[2].height as usize;
            let scroll = if sel >= list_h && list_h > 0 { sel + 1 - list_h } else { 0 };
            let mut items: Vec<ListItem> = Vec::new();
            if filtered.is_empty() {
                let msg = if secrets.is_empty() {
                    "  (vault is empty)"
                } else {
                    "  (no secrets match your search)"
                };
                items.push(ListItem::new(Span::styled(msg, theme.dimmed())));
            } else {
                let id_w = 22usize;
                let label_w = (chunks[2].width as usize).saturating_sub(id_w + 11).max(8);
                for (vis_i, filtered_idx) in (scroll..(scroll + list_h).min(filtered.len())).enumerate() {
                    let s = filtered[filtered_idx];
                    layout.hits.push((
                        Rect::new(chunks[2].x, chunks[2].y + vis_i as u16, chunks[2].width, 1),
                        ModalClick::SecretPickerRow(filtered_idx),
                    ));
                    let tag = match s.kind {
                        SecretKind::Password => "[PASS]",
                        SecretKind::PrivateKey => "[KEY ]",
                    };
                    let is_sel = filtered_idx == sel;
                    let row_style = if is_sel { theme.selected() } else { theme.base() };
                    let line = format!(
                        " {tag} {:<id_w$} {}",
                        truncate_right_str(&s.id, id_w),
                        truncate_right_str(&s.label, label_w),
                    );
                    items.push(ListItem::new(Span::styled(line, row_style)));
                }
            }
            f.render_widget(List::new(items).style(theme.base()), chunks[2]);

            render_button_bar(
                f,
                chunks[3],
                &mut layout,
                &[
                    ("[Enter / DblClick] Use Secret", ModalClick::SecretPickerSelect, true),
                    ("[Esc] Back", ModalClick::Close, false),
                ],
                theme,
            );
        }

        Modal::FilePicker(fp) => {
            let popup = centered_rect(74, area.height.saturating_sub(6).clamp(16, 28), area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(fp.title.as_str())
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1), // quick-jump toolbar
                    Constraint::Length(1), // current path / filter
                    Constraint::Min(4),    // directory listing
                    Constraint::Length(1), // action buttons
                ])
                .split(inner);
            layout.list_rect = chunks[2];

            // Quick-jump toolbar
            let hidden_lbl = if fp.show_hidden { "[. Hidden:ON]" } else { "[. Hidden:OFF]" };
            render_button_bar(
                f,
                chunks[0],
                &mut layout,
                &[
                    ("[~] ~/.ssh", ModalClick::FilePickerJumpSsh, fp.highlight_keys),
                    ("[Home]", ModalClick::FilePickerJumpHome, false),
                    ("[.. Up]", ModalClick::FilePickerUp, false),
                    (hidden_lbl, ModalClick::FilePickerToggleHidden, false),
                    ("[/] Filter", ModalClick::FilePickerFilter, fp.filtering),
                ],
                theme,
            );

            // Current path + optional filter
            let path_s = portable_path(&fp.dir);
            let path_line = if fp.filtering {
                Line::from(vec![
                    Span::styled("Filter: ", theme.accent()),
                    Span::styled(&fp.filter, theme.base()),
                    Span::styled("_   ", theme.accent()),
                    Span::styled(truncate_left_str(&path_s, chunks[1].width.saturating_sub(24) as usize), theme.dimmed()),
                ])
            } else if !fp.filter.is_empty() {
                Line::from(vec![
                    Span::styled(truncate_left_str(&path_s, chunks[1].width.saturating_sub(18) as usize), theme.accent()),
                    Span::styled(format!("  [/{}]", fp.filter), theme.dimmed()),
                ])
            } else {
                Line::from(Span::styled(
                    truncate_left_str(&path_s, chunks[1].width.saturating_sub(1) as usize),
                    theme.accent(),
                ))
            };
            f.render_widget(Paragraph::new(path_line), chunks[1]);

            // Directory & file listing
            let visible = fp.visible();
            let total_rows = visible.len() + 1; // row 0 is ".."
            let sel = fp.selected.min(total_rows.saturating_sub(1));
            let list_h = chunks[2].height as usize;
            let scroll = if sel >= list_h && list_h > 0 { sel + 1 - list_h } else { 0 };
            let w = chunks[2].width as usize;

            let mut items = Vec::with_capacity(list_h);
            for (vis_i, row_idx) in (scroll..(scroll + list_h).min(total_rows)).enumerate() {
                layout.hits.push((
                    Rect::new(chunks[2].x, chunks[2].y + vis_i as u16, chunks[2].width, 1),
                    ModalClick::FilePickerRow(row_idx),
                ));
                let is_sel = row_idx == sel;
                if row_idx == 0 {
                    let st = if is_sel { theme.selected() } else { theme.dimmed() };
                    items.push(ListItem::new(Span::styled(" [UP ] ../ (parent directory)", st)));
                } else {
                    let e = visible[row_idx - 1];
                    let is_key = fp.highlight_keys && is_likely_ssh_key(e, &fp.dir);
                    let tag = if e.is_dir {
                        "[DIR]"
                    } else if is_key {
                        "[KEY]"
                    } else {
                        "     "
                    };
                    let size_s = if e.is_dir { String::new() } else { format_size(e.size) };
                    let name_w = w.saturating_sub(17);
                    let display = if e.is_dir { format!("{}/", e.name) } else { e.name.clone() };
                    let line = format!(" {tag} {:<name_w$} {:>8}", truncate_right_str(&display, name_w), size_s);
                    let st = if is_sel {
                        theme.selected()
                    } else if is_key {
                        theme.accent()
                    } else if e.is_dir {
                        theme.base().add_modifier(Modifier::BOLD)
                    } else {
                        theme.base()
                    };
                    items.push(ListItem::new(Span::styled(line, st)));
                }
            }
            f.render_widget(List::new(items).style(theme.base()), chunks[2]);

            render_button_bar(
                f,
                chunks[3],
                &mut layout,
                &[
                    ("[Enter / DblClick] Open / Select", ModalClick::FilePickerSelect, true),
                    ("[Esc] Cancel", ModalClick::Close, false),
                ],
                theme,
            );
        }

        Modal::HostKeyVerify(ch) => {
            let popup = centered_rect(68, 13, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let p = &ch.prompt;
            let title = if p.changed {
                " ! WARNING: REMOTE HOST KEY CHANGED ! "
            } else {
                " VERIFY SSH HOST KEY (TOFU) "
            };
            let border = if p.changed { theme.error() } else { theme.border(true) };
            let block = Block::default()
                .title(title)
                .title_style(border)
                .borders(Borders::ALL)
                .border_style(border)
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(5), Constraint::Length(1)])
                .split(inner);

            let mut lines = vec![
                Line::from(vec![
                    Span::styled("Host:        ", theme.dimmed()),
                    Span::styled(format!("{}:{}", p.host, p.port), theme.accent()),
                ]),
                Line::from(vec![
                    Span::styled("Algorithm:   ", theme.dimmed()),
                    Span::styled(&p.algorithm, theme.base()),
                ]),
                Line::from(vec![
                    Span::styled("Fingerprint: ", theme.dimmed()),
                    Span::styled(&p.fingerprint, theme.base().add_modifier(Modifier::BOLD)),
                ]),
                Line::from(""),
            ];
            if p.changed {
                lines.push(Line::from(Span::styled(
                    format!(
                        "DANGER: Key differs from known_hosts (line {})! Possible MITM or reinstalled host.",
                        p.line.unwrap_or(0)
                    ),
                    theme.error(),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "This host is not in known_hosts. Trust and save this fingerprint?",
                    theme.base(),
                )));
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[
                    ("[y] Trust & Connect", ModalClick::HostKeyAccept(true), true),
                    ("[n / Esc] Reject", ModalClick::HostKeyAccept(false), false),
                ],
                theme,
            );
        }

        Modal::AuthInput { challenge, input } => {
            let popup = centered_rect(56, 10, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(format!(" {} ", challenge.prompt.title))
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(1)])
                .split(inner);

            let shown = if challenge.prompt.masked {
                "*".repeat(input.len())
            } else {
                input.clone()
            };
            let lines = vec![
                Line::from(Span::styled(&challenge.prompt.prompt, theme.base())),
                Line::from(""),
                Line::from(vec![
                    Span::styled("> ", theme.accent()),
                    Span::styled(shown, theme.base()),
                    Span::styled("_", theme.accent()),
                ]),
            ];
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[
                    ("[Enter] Submit", ModalClick::AuthSubmit, true),
                    ("[Esc] Cancel", ModalClick::Close, false),
                ],
                theme,
            );
        }

        Modal::SftpPrompt { kind, input, browse_focused } => {
            let popup = centered_rect(64, 9, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let (title, prompt, is_confirm, allow_browse) = match kind {
                SftpPromptKind::Mkdir => (" NEW REMOTE DIRECTORY ", "Directory name:".to_string(), false, false),
                SftpPromptKind::Rename { .. } => (" RENAME REMOTE ENTRY ", "New name / path:".to_string(), false, false),
                SftpPromptKind::Chmod { path } => (" CHMOD ", format!("Octal mode for {path} (e.g. 755):"), false, false),
                SftpPromptKind::GoPath => (" GO TO REMOTE PATH ", "Path:".to_string(), false, false),
                SftpPromptKind::UploadPath => (
                    " UPLOAD LOCAL FILE ",
                    "Local file path (Tab to Browse, or drop file onto window):".to_string(),
                    false,
                    true,
                ),
                SftpPromptKind::DownloadPath { .. } => (" DOWNLOAD TO LOCAL PATH ", "Destination local path:".to_string(), false, false),
                SftpPromptKind::DeleteConfirm { path, is_dir } => (
                    " CONFIRM DELETE ",
                    format!("Delete remote {} '{path}'? [y/N]", if *is_dir { "directory" } else { "file" }),
                    true,
                    false,
                ),
            };
            let block = Block::default()
                .title(title)
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(1)])
                .split(inner);

            let on_browse = allow_browse && *browse_focused;
            let mut lines = vec![Line::from(Span::styled(prompt, theme.base())), Line::from("")];
            if !is_confirm {
                let row_y = chunks[0].y + 2;
                if allow_browse {
                    let browse_lbl = "[ Browse... ]";
                    let browse_w = browse_lbl.chars().count() as u16;
                    let right_edge = chunks[0].x + chunks[0].width;
                    let bx = right_edge.saturating_sub(browse_w);
                    layout.hits.push((Rect::new(bx, row_y, browse_w, 1), ModalClick::SftpPromptBrowse));
                    layout.hits.push((Rect::new(chunks[0].x, row_y, chunks[0].width, 1), ModalClick::SftpPromptInput));
                    let cur = if on_browse { "" } else { "_" };
                    let val_str = format!("{input}{cur}");
                    let max_val = bx.saturating_sub(chunks[0].x + 4) as usize;
                    let shown = truncate_left_str(&val_str, max_val.max(8));
                    let gap = bx
                        .saturating_sub(chunks[0].x + 2 + shown.chars().count() as u16)
                        .max(1) as usize;
                    let val_style = if on_browse { theme.base() } else { theme.selected() };
                    let browse_style = if on_browse {
                        theme.selected().add_modifier(Modifier::BOLD)
                    } else {
                        theme.accent().add_modifier(Modifier::BOLD)
                    };
                    lines.push(Line::from(vec![
                        Span::styled("> ", theme.accent()),
                        Span::styled(shown, val_style),
                        Span::styled(" ".repeat(gap), theme.base()),
                        Span::styled(browse_lbl, browse_style),
                    ]));
                } else {
                    lines.push(Line::from(vec![
                        Span::styled("> ", theme.accent()),
                        Span::styled(input.as_str(), theme.base()),
                        Span::styled("_", theme.accent()),
                    ]));
                }
            }
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);

            if is_confirm {
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        ("[y] Delete", ModalClick::SftpDeleteConfirm(true), true),
                        ("[n / Esc] Cancel", ModalClick::SftpDeleteConfirm(false), false),
                    ],
                    theme,
                );
            } else if allow_browse {
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        (
                            if on_browse { "[Enter] Open Picker" } else { "[Enter] Upload" },
                            if on_browse { ModalClick::SftpPromptBrowse } else { ModalClick::SftpPromptSubmit },
                            true,
                        ),
                        ("[Tab / Ctrl+O] Browse...", ModalClick::SftpPromptBrowse, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            } else {
                render_button_bar(
                    f,
                    chunks[1],
                    &mut layout,
                    &[
                        ("[Enter] Confirm", ModalClick::SftpPromptSubmit, true),
                        ("[Esc] Cancel", ModalClick::Close, false),
                    ],
                    theme,
                );
            }
        }

        Modal::QuickEditor { remote_path, lines, row, col, scroll, dirty, .. } => {
            let popup = centered_rect(86, area.height.saturating_sub(4).max(14), area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let mark = if *dirty { " [MODIFIED]" } else { "" };
            let block = Block::default()
                .title(format!(" EDIT: {remote_path}{mark} "))
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(1)])
                .split(inner);
            layout.list_rect = chunks[0];
            let vis_h = chunks[0].height as usize;
            let mut rendered = Vec::with_capacity(vis_h);
            for (vis_i, (idx, line)) in lines.iter().enumerate().skip(*scroll).take(vis_h).enumerate() {
                let row_y = chunks[0].y + vis_i as u16;
                layout.hits.push((
                    Rect::new(chunks[0].x, row_y, chunks[0].width, 1),
                    ModalClick::QuickEditorCell { row: idx, col: 0 },
                ));
                let ln = format!("{:>4} ", idx + 1);
                if idx == *row {
                    let chars: Vec<char> = line.chars().collect();
                    let c = (*col).min(chars.len());
                    let before: String = chars[..c].iter().collect();
                    let cur = chars.get(c).copied().unwrap_or(' ');
                    let after: String = if c < chars.len() { chars[c + 1..].iter().collect() } else { String::new() };
                    rendered.push(Line::from(vec![
                        Span::styled(ln, theme.accent()),
                        Span::styled(before, theme.base()),
                        Span::styled(cur.to_string(), theme.selected()),
                        Span::styled(after, theme.base()),
                    ]));
                } else {
                    rendered.push(Line::from(vec![
                        Span::styled(ln, theme.dimmed()),
                        Span::styled(line.as_str(), theme.base()),
                    ]));
                }
            }
            f.render_widget(Paragraph::new(rendered), chunks[0]);

            let status = format!("Ln {}, Col {}  ", row + 1, col + 1);
            let st_w = status.chars().count() as u16;
            let bar_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(st_w), Constraint::Min(10)])
                .split(chunks[1]);
            f.render_widget(Paragraph::new(Span::styled(status, theme.bar())), bar_chunks[0]);
            render_button_bar(
                f,
                bar_chunks[1],
                &mut layout,
                &[
                    ("[Ctrl+S] Save", ModalClick::QuickEditorSave, true),
                    ("[Ctrl+C] Copy", ModalClick::QuickEditorCopy, false),
                    ("[Ctrl+V] Paste", ModalClick::QuickEditorPaste, false),
                    ("[Esc] Close", ModalClick::Close, false),
                ],
                theme,
            );
        }

        Modal::GitConfig(st) => render_git_config(f, area, &mut layout, st, cfg, theme),
        Modal::GitConflict { files, selected, diff } => {
            let popup = centered_rect(80, area.height.saturating_sub(6).max(14), area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" GIT MERGE CONFLICT RESOLVER ")
                .title_style(theme.error())
                .borders(Borders::ALL)
                .border_style(theme.error())
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(4), Constraint::Min(4), Constraint::Length(1)])
                .split(inner);
            layout.list_rect = chunks[0];
            let items: Vec<ListItem> = files
                .iter()
                .enumerate()
                .take(chunks[0].height as usize)
                .map(|(i, file)| {
                    layout.hits.push((
                        Rect::new(chunks[0].x, chunks[0].y + i as u16, chunks[0].width, 1),
                        ModalClick::GitConflictRow(i),
                    ));
                    let st = if i == *selected { theme.selected() } else { theme.base() };
                    ListItem::new(Span::styled(format!(" ! {file}"), st))
                })
                .collect();
            f.render_widget(List::new(items), chunks[0]);
            f.render_widget(
                Paragraph::new(diff.as_str())
                    .style(theme.dimmed())
                    .block(Block::default().borders(Borders::TOP).border_style(theme.border(false))),
                chunks[1],
            );
            render_button_bar(
                f,
                chunks[2],
                &mut layout,
                &[
                    ("[L] Keep Local", ModalClick::GitConflictKeepLocal, true),
                    ("[R] Take Remote", ModalClick::GitConflictTakeRemote, true),
                    ("[A] Abort Rebase", ModalClick::GitConflictAbort, false),
                    ("[Esc] Close", ModalClick::Close, false),
                ],
                theme,
            );
        }

        Modal::Settings { selected } => {
            let popup = centered_rect(64, 14, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" CRT APPEARANCE & THEME (F6) ")
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(8), Constraint::Length(1)])
                .split(inner);
            layout.list_rect = chunks[0];

            let on_off = |b: bool| if b { "[ON ]" } else { "[OFF]" };
            let theme_names: Vec<String> = theme::all(None).into_iter().map(|t| t.name).collect();
            let items = [
                format!("Theme               : < {} > ({} built-in)", cfg.theme, theme_names.len()),
                format!("CRT Font Size       : < {} px >", cfg.font_size),
                format!("CRT Effect Master   : {}", on_off(cfg.crt_effect)),
                format!("  Phosphor Glow     : {}", on_off(cfg.glow)),
                format!("  Scanlines         : {}", on_off(cfg.scanlines)),
                format!("  Rounded Vignette  : {}", on_off(cfg.vignette)),
                format!("Tint Terminal ANSI  : {}", on_off(cfg.tint_terminal_ansi)),
                format!("Import ~/.ssh/config: [ Click / Enter ]"),
            ];
            let mut lines = Vec::new();
            for (i, label) in items.iter().enumerate() {
                layout.hits.push((
                    Rect::new(chunks[0].x, chunks[0].y + i as u16, chunks[0].width, 1),
                    ModalClick::SettingsRow(i),
                ));
                let st = if i == *selected { theme.selected() } else { theme.base() };
                lines.push(Line::from(Span::styled(format!(" {label}"), st)));
            }
            f.render_widget(Paragraph::new(lines), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[("[Esc] Save & Close", ModalClick::Close, true)],
                theme,
            );
        }

        Modal::Help => {
            let popup = centered_rect(76, 25, area);
            layout.popup = popup;
            f.render_widget(Clear, popup);
            let block = Block::default()
                .title(" N7-SSH KEYBOARD & MOUSE SHORTCUTS ")
                .title_style(theme.title(true))
                .borders(Borders::ALL)
                .border_style(theme.border(true))
                .style(theme.base());
            let inner = block.inner(popup);
            f.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(10), Constraint::Length(1)])
                .split(inner);

            let lines = vec![
                Line::from(Span::styled(" GLOBAL (all top/bottom menu badges and tabs are clickable)", theme.accent())),
                Line::from("  F1            Help               |  F2 / F3  Toggle Hosts / SFTP"),
                Line::from("  F4            Git Config + Token |  F5       Git Sync Inventory"),
                Line::from("  F6            CRT & Theme        |  F10      Vault Lock/Unlock (TOTP)"),
                Line::from("  Alt+Left/Right  Switch Pane      |  Alt+1..9 Tabs  |  Alt+W Close"),
                Line::from("  Ctrl+Q        Quit n7ssh         |  Tab      Cycle non-shell panes"),
                Line::from(Span::styled(" GIT SYNC", theme.accent())),
                Line::from("  Existing SSH/credential auth used as-is; F4 Token Setup: PAT -> pick/create private (.n7ssh.json)"),
                Line::from(Span::styled(" TERMINAL & FORMS", theme.accent())),
                Line::from("  Terminal      Drag / dbl-click select & copy | Ctrl+Shift+C/V"),
                Line::from("                Mid/Right-click paste | Shift+PgUp/PgDn scroll | Enter reconnect"),
                Line::from("  Modals        Tab/Arrows incl. [ Browse... ] (Enter/Space) | Ctrl+O / F2 Picker"),
                Line::from("  Host Editor   Vault Secret: [ Search Vault ] or F2 searches vault"),
                Line::from("                Ctrl+C/V copy/paste | Ctrl+S save | Esc close"),
                Line::from(""),
                Line::from(Span::styled(" HOSTS PANE                         SFTP PANE", theme.accent())),
                Line::from("  Enter  Connect (or dbl-click)       Enter / Bksp  Open dir / Parent"),
                Line::from("  a/e/d  Add / Edit / Delete host     u / d / Drag  Upload / Down / Drop"),
                Line::from("  k      Encrypted Vault Secrets      e / n / r     Edit / Mkdir / Ren"),
                Line::from("  i      Import ~/.ssh/config         m / x / Del   Chmod / Delete"),
                Line::from("  /      Filter hosts                 . / g / s     Hidden / Go / CWD"),
                Line::from("                                      Esc or [×]    Cancel transfer"),
            ];
            f.render_widget(Paragraph::new(lines).alignment(Alignment::Left), chunks[0]);
            render_button_bar(
                f,
                chunks[1],
                &mut layout,
                &[("[Esc / F1 / Click] Close", ModalClick::Close, true)],
                theme,
            );
        }
    }
    let _ = ModalLayout::push_button_row;
    layout
}

fn render_git_config(
    f: &mut Frame,
    area: Rect,
    layout: &mut ModalLayout,
    st: &GitConfigState,
    cfg: &Config,
    theme: &Theme,
) {
    match st.step {
        GitStep::Main => render_git_main(f, area, layout, st, cfg, theme),
        GitStep::Token => render_git_token(f, area, layout, st, theme),
        GitStep::Repos => render_git_repos(f, area, layout, st, theme),
    }
}

/// Button bar where the third tuple element highlights the keyboard-focused action.
fn render_focused_buttons(
    f: &mut Frame,
    area: Rect,
    layout: &mut ModalLayout,
    buttons: &[(&str, ModalClick, bool)],
    theme: &Theme,
) {
    let mut spans = Vec::new();
    let mut x = area.x;
    let right = area.x + area.width;
    for (idx, (lbl, act, focused)) in buttons.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", theme.base()));
            x = x.saturating_add(2);
        }
        let w = lbl.chars().count() as u16;
        if x < right {
            layout.hits.push((Rect::new(x, area.y, w.min(right - x), 1), *act));
        }
        let st = if *focused {
            theme.selected().add_modifier(Modifier::BOLD)
        } else {
            theme.accent().add_modifier(Modifier::BOLD)
        };
        spans.push(Span::styled(*lbl, st));
        x = x.saturating_add(w);
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_git_main(
    f: &mut Frame,
    area: Rect,
    layout: &mut ModalLayout,
    st: &GitConfigState,
    cfg: &Config,
    theme: &Theme,
) {
    let popup = centered_rect(72, 12, area);
    layout.popup = popup;
    f.render_widget(Clear, popup);
    let block = Block::default()
        .title(" GIT CONFIGURATION & SYNC (F4) ")
        .title_style(theme.title(true))
        .borders(Borders::ALL)
        .border_style(theme.border(true))
        .style(theme.base());
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(4), Constraint::Length(1)])
        .split(inner);

    let repo_str = cfg.repo_dir.to_string_lossy();
    let auth_line = if let Some(hint) = &st.existing_auth_hint {
        hint.clone()
    } else if cfg.git_provider.is_empty() {
        "system git credentials (SSH agent/keys or credential helper)".to_string()
    } else {
        format!("{} token (HTTPS)", GitProvider::from_slug(&cfg.git_provider).label())
    };
    let info = vec![
        Line::from(vec![
            Span::styled("  Repo Path   : ", theme.dimmed()),
            Span::styled(truncate_left_str(&repo_str, chunks[0].width.saturating_sub(17) as usize), theme.base()),
        ]),
        Line::from(vec![
            Span::styled("  Sync Status : ", theme.dimmed()),
            Span::styled(st.status_line.as_str(), theme.accent()),
        ]),
        Line::from(vec![
            Span::styled("  Auth        : ", theme.dimmed()),
            Span::styled(truncate_right_str(&auth_line, chunks[0].width.saturating_sub(17) as usize), theme.base()),
        ]),
        Line::from(""),
    ];
    f.render_widget(Paragraph::new(info), chunks[0]);

    let on_off = |b: bool| if b { "[ON ]" } else { "[OFF]" };
    let r_active = st.field == 0;
    let a_active = st.field == 1;
    let r_cur = if r_active { "_" } else { "" };
    let r_val = if st.remote.is_empty() && !r_active {
        "(none - type or Ctrl+V paste Git remote URL)".to_string()
    } else {
        format!("{}{r_cur}", st.remote)
    };
    layout.hits.push((
        Rect::new(chunks[1].x, chunks[1].y, chunks[1].width, 1),
        ModalClick::GitConfigField(0),
    ));
    layout.hits.push((
        Rect::new(chunks[1].x, chunks[1].y + 1, chunks[1].width, 1),
        ModalClick::GitConfigToggleAutoSync,
    ));

    let form_lines = vec![
        Line::from(vec![
            Span::styled(if r_active { "> " } else { "  " }, if r_active { theme.accent() } else { theme.dimmed() }),
            Span::styled("Remote URL  ", if r_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(": ", theme.dimmed()),
            Span::styled(
                truncate_left_str(&r_val, chunks[1].width.saturating_sub(17) as usize),
                if r_active { theme.selected() } else { theme.base() },
            ),
        ]),
        Line::from(vec![
            Span::styled(if a_active { "> " } else { "  " }, if a_active { theme.accent() } else { theme.dimmed() }),
            Span::styled("Auto-Sync   ", if a_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(": ", theme.dimmed()),
            Span::styled(on_off(st.auto_sync), if a_active { theme.selected() } else { theme.base() }),
            Span::styled("  (auto-push after host/secret edits)", theme.dimmed()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "  Tip: SSH URLs use your existing git auth. No keys set up? Use a token.",
            theme.dimmed(),
        )),
    ];
    f.render_widget(Paragraph::new(form_lines), chunks[1]);

    render_focused_buttons(
        f,
        chunks[2],
        layout,
        &[
            ("[ Token Setup ]", ModalClick::GitOpenTokenWizard, st.field == 2),
            ("[ Save ]", ModalClick::GitConfigSave, st.field == 3),
            ("[ Save & Sync Now ]", ModalClick::GitConfigSaveAndSync, st.field == 4),
            ("[Esc] Cancel", ModalClick::Close, false),
        ],
        theme,
    );
}

fn render_git_token(f: &mut Frame, area: Rect, layout: &mut ModalLayout, st: &GitConfigState, theme: &Theme) {
    let popup = centered_rect(74, 13, area);
    layout.popup = popup;
    f.render_widget(Clear, popup);
    let block = Block::default()
        .title(" GIT TOKEN SETUP ")
        .title_style(theme.title(true))
        .borders(Borders::ALL)
        .border_style(theme.border(true))
        .style(theme.base());
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(5), Constraint::Length(1), Constraint::Length(1)])
        .split(inner);

    let intro = vec![
        Line::from(vec![
            Span::styled("  Create a token at: ", theme.dimmed()),
            Span::styled(st.provider.token_help_url(), theme.accent()),
        ]),
        Line::from(Span::styled(
            "  The token is validated, then stored encrypted inside your vault.",
            theme.dimmed(),
        )),
    ];
    f.render_widget(Paragraph::new(intro), chunks[0]);

    let p_active = st.field == 0;
    let t_active = st.field == 1;
    let s_active = st.field == 2;
    layout.hits.push((
        Rect::new(chunks[1].x, chunks[1].y, chunks[1].width, 1),
        ModalClick::GitProviderCycle(1),
    ));
    layout.hits.push((
        Rect::new(chunks[1].x, chunks[1].y + 1, chunks[1].width, 1),
        ModalClick::GitConfigField(1),
    ));
    if st.saved_token_available {
        layout.hits.push((
            Rect::new(chunks[1].x, chunks[1].y + 2, chunks[1].width, 1),
            ModalClick::GitUseSavedToken,
        ));
    }

    let masked: String = "*".repeat(st.token.chars().count());
    let t_val = if st.token.is_empty() && !t_active {
        "(paste token with Ctrl+V)".to_string()
    } else {
        format!("{masked}{}", if t_active { "_" } else { "" })
    };
    let saved_line = if st.saved_token_available {
        Line::from(vec![
            Span::styled(if s_active { "> " } else { "  " }, if s_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(
                "[ Use Saved Token ]",
                if s_active { theme.selected() } else { theme.accent() },
            ),
            Span::styled("  (found in unlocked vault)", theme.dimmed()),
        ])
    } else {
        Line::from(Span::styled(
            "  (unlock the vault to reuse a saved token)",
            theme.dimmed(),
        ))
    };
    let form_lines = vec![
        Line::from(vec![
            Span::styled(if p_active { "> " } else { "  " }, if p_active { theme.accent() } else { theme.dimmed() }),
            Span::styled("Provider  ", if p_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(": ", theme.dimmed()),
            Span::styled(
                format!("< {} >", st.provider.label()),
                if p_active { theme.selected() } else { theme.base() },
            ),
            Span::styled("  (Left/Right to switch)", theme.dimmed()),
        ]),
        Line::from(vec![
            Span::styled(if t_active { "> " } else { "  " }, if t_active { theme.accent() } else { theme.dimmed() }),
            Span::styled("Token     ", if t_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(": ", theme.dimmed()),
            Span::styled(t_val, if t_active { theme.selected() } else { theme.base() }),
        ]),
        saved_line,
    ];
    f.render_widget(Paragraph::new(form_lines), chunks[1]);

    let status = if let Some(err) = &st.error {
        Line::from(Span::styled(truncate_right_str(err, chunks[2].width as usize), theme.error()))
    } else if let Some(busy) = &st.busy {
        Line::from(Span::styled(busy.as_str(), theme.accent()))
    } else if !st.account.is_empty() {
        Line::from(Span::styled(format!("Authenticated as {}", st.account), theme.badge_ok()))
    } else {
        Line::from("")
    };
    f.render_widget(Paragraph::new(status), chunks[2]);

    render_focused_buttons(
        f,
        chunks[3],
        layout,
        &[
            ("[ Validate & Load Repos ]", ModalClick::GitValidateToken, st.field == 3),
            ("[ < Back ]", ModalClick::GitWizardBack, false),
            ("[Esc] Cancel", ModalClick::Close, false),
        ],
        theme,
    );
}

fn render_git_repos(f: &mut Frame, area: Rect, layout: &mut ModalLayout, st: &GitConfigState, theme: &Theme) {
    let popup = centered_rect(86, area.height.saturating_sub(4).clamp(18, 30), area);
    layout.popup = popup;
    f.render_widget(Clear, popup);
    let title = format!(" CONNECT {} REPOSITORY - {} ", st.provider.label().to_uppercase(), st.account);
    let block = Block::default()
        .title(title)
        .title_style(theme.title(true))
        .borders(Borders::ALL)
        .border_style(theme.border(true))
        .style(theme.base());
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(2),
            Constraint::Length(1),
        ])
        .split(inner);

    let status = if let Some(err) = &st.error {
        Line::from(Span::styled(truncate_right_str(err, chunks[0].width as usize), theme.error()))
    } else if let Some(busy) = &st.busy {
        Line::from(Span::styled(busy.as_str(), theme.accent()))
    } else {
        Line::from(Span::styled(
            "  [n7ssh] = vault repo marker. Enter connects to the selected repo.",
            theme.dimmed(),
        ))
    };
    f.render_widget(Paragraph::new(status), chunks[0]);

    let f_active = st.field == 0;
    layout.hits.push((
        Rect::new(chunks[1].x, chunks[1].y, chunks[1].width, 1),
        ModalClick::GitConfigField(0),
    ));
    let filter_line = Line::from(vec![
        Span::styled(if f_active { "> " } else { "  " }, if f_active { theme.accent() } else { theme.dimmed() }),
        Span::styled("Search    ", if f_active { theme.accent() } else { theme.dimmed() }),
        Span::styled(": ", theme.dimmed()),
        Span::styled(
            format!("{}{}", st.repo_filter, if f_active { "_" } else { "" }),
            if f_active { theme.selected() } else { theme.base() },
        ),
    ]);
    f.render_widget(Paragraph::new(filter_line), chunks[1]);

    let filtered = st.filtered_repos();
    let visible_h = chunks[2].height as usize;
    let scroll = st.repo_scroll.min(filtered.len().saturating_sub(1));
    let mut lines: Vec<Line> = Vec::new();
    for (vis, (orig, repo)) in filtered.iter().enumerate().skip(scroll).take(visible_h) {
        let selected = *orig == st.repo_selected;
        let y = chunks[2].y + vis as u16;
        layout.hits.push((Rect::new(chunks[2].x, y, chunks[2].width, 1), ModalClick::GitRepoRow(vis + scroll)));
        let badge = if repo.is_n7ssh { " [n7ssh]" } else { "" };
        let vis_lbl = if repo.private { "(private)" } else { "(PUBLIC)" };
        let desc = if repo.description.is_empty() {
            String::new()
        } else {
            format!(" - {}", repo.description)
        };
        let text = format!(
            "{} {}{} {} {}",
            if selected { ">" } else { " " },
            repo.full_name,
            badge,
            vis_lbl,
            desc
        );
        let style = if selected {
            theme.selected()
        } else if repo.is_n7ssh {
            theme.accent()
        } else {
            theme.base()
        };
        lines.push(Line::from(Span::styled(
            truncate_right_str(&text, chunks[2].width as usize),
            style,
        )));
    }
    if filtered.is_empty() {
        lines.push(Line::from(Span::styled(
            if st.repos.is_empty() { "  (account has no repositories yet)" } else { "  (no matches)" },
            theme.dimmed(),
        )));
    }
    layout.list_rect = chunks[2];
    f.render_widget(Paragraph::new(lines), chunks[2]);

    let n_active = st.field == 2;
    layout.hits.push((
        Rect::new(chunks[3].x, chunks[3].y, chunks[3].width, 1),
        ModalClick::GitConfigField(2),
    ));
    let create_lines = vec![
        Line::from(vec![
            Span::styled(if n_active { "> " } else { "  " }, if n_active { theme.accent() } else { theme.dimmed() }),
            Span::styled("New repo  ", if n_active { theme.accent() } else { theme.dimmed() }),
            Span::styled(": ", theme.dimmed()),
            Span::styled(
                format!("{}{}", st.new_name, if n_active { "_" } else { "" }),
                if n_active { theme.selected() } else { theme.base() },
            ),
        ]),
        Line::from(Span::styled(
            "  Created repositories are ALWAYS private and carry the n7ssh marker.",
            theme.dimmed(),
        )),
    ];
    f.render_widget(Paragraph::new(create_lines), chunks[3]);

    render_focused_buttons(
        f,
        chunks[4],
        layout,
        &[
            ("[ Connect Selected ]", ModalClick::GitRepoConnect, st.field == 1),
            ("[ Create ]", ModalClick::GitRepoCreate, st.field == 3),
            ("[ < Back ]", ModalClick::GitWizardBack, false),
            ("[Esc] Cancel", ModalClick::Close, false),
        ],
        theme,
    );
}
/// Groups a Base32 secret in blocks of 4 for readable display.
fn grouped_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let mut out = String::new();
    for (i, chunk) in chars.chunks(4).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.extend(chunk);
    }
    out
}

/// Row index of the next line to be pushed into a modal paragraph.
fn idx_line(lines: &[Line<'_>]) -> u16 {
    lines.len() as u16
}

/// Renders a QR matrix as half-block terminal lines (two vertical modules per
/// cell) with a white quiet zone. Uses hard RGB black/white so it stays
/// high-contrast and scannable in both the TUI and the CRT renderer.
fn qr_lines(qr: &[Vec<bool>], qz: usize) -> Vec<Line<'static>> {
    const DARK: Color = Color::Rgb(0, 0, 0);
    const LIGHT: Color = Color::Rgb(255, 255, 255);
    let n = qr.len();
    let total = n + 2 * qz;
    let rows = total.div_ceil(2);
    let is_dark = |x: isize, y: isize| -> bool {
        let xi = x - qz as isize;
        let yi = y - qz as isize;
        xi >= 0 && yi >= 0 && (xi as usize) < n && (yi as usize) < n && qr[yi as usize][xi as usize]
    };
    let mut lines = Vec::with_capacity(rows);
    for r in 0..rows {
        let y_top = (r * 2) as isize;
        let y_bot = y_top + 1;
        let mut spans = Vec::with_capacity(total);
        for x in 0..total {
            let fg = if is_dark(x as isize, y_top) { DARK } else { LIGHT };
            let bg = if is_dark(x as isize, y_bot) { DARK } else { LIGHT };
            spans.push(Span::styled("▀", Style::default().fg(fg).bg(bg)));
        }
        lines.push(Line::from(spans));
    }
    lines
}

fn truncate_left_str(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max || max < 4 {
        return s.to_string();
    }
    format!("...{}", chars[chars.len() - (max - 3)..].iter().collect::<String>())
}

fn truncate_right_str(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max || max < 2 {
        return s.to_string();
    }
    format!("{}~", chars[..max - 1].iter().collect::<String>())
}
