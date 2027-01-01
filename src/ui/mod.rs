pub mod hosts;
pub mod modals;
pub mod sftp;
pub mod terminal;

use crate::{
    clipboard::Clipboard,
    config::Config,
    gitapi::{self, GitProvider, RemoteRepo},
    input::{Button, Event, Key, KeyEv, MouseEv, MouseKind},
    render::{Waker, font},
    ssh::{
        PendingUploadOp, SessionStatus, SessionTab, SftpState,
        client::{ClientEvent, ConnectSpec, ResolvedAuth, spawn_session},
        drain_client_events,
        sftp::{SftpCmd, SftpEvent, join_remote, parent_remote},
        term::{VteScreen, encode_key},
    },
    theme::{self, Theme},
    ui::{
        hosts::{HostRow, build_host_rows, render_hosts_pane},
        modals::{
            FilePickerState, FilePickerTarget, GitConfigState, GitStep, HostForm, Modal, ModalClick, ModalLayout,
            SecretForm, SecretPickerState, SftpPromptKind, expand_tilde, portable_path, render_modal,
        },
        sftp::render_remote_sftp_pane,
        terminal::render_terminal_pane,
    },
    vault::{
        VaultManager, VaultMode,
        crypto::{SecretKind, SecretPayload},
        git::{self, ConflictChoice, ConnectOutcome, GitState, SyncOutcome},
        store::{AuthMethod, Host, slugify},
        totp,
    },
};
use anyhow::Result;
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    text::{Line, Span},
    widgets::Paragraph,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Hosts,
    Terminal,
    SftpRemote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitAction {
    ShowHelp,
    ToggleHosts,
    ToggleSftp,
    OpenGitConfig,
    GitSync,
    OpenSettings,
    ToggleVaultLock,
    ToggleCrt,
    CycleFocus,
    Quit,
    ClearToast,
    SelectTab(usize),
    CloseTab(usize),
    HostFilterFocus,
    HostRow(usize),
    HostAdd,
    HostEdit,
    HostDelete,
    OpenSecrets,
    ImportSshConfig,
    ConnectSelectedHost,
    SftpToggleCwd,
    SftpGoPath,
    SftpRemoteRow(usize),
    SftpUpload,
    SftpDownload,
    SftpMkdir,
    SftpEdit,
    SftpRename,
    SftpDelete,
    SftpCancelTransfer,
}

enum GitMsg {
    InitDone { status: GitState, reload: bool },
    Status(GitState),
    SyncDone(Result<SyncOutcome>),
    ConflictResolved { remaining: Result<Vec<String>> },
    DiffLoaded { diff: String },
    ReposLoaded { result: Result<(String, Vec<RemoteRepo>)> },
    RepoCreated { result: Result<RemoteRepo> },
    Connected { result: Result<ConnectReport> },
}

/// Outcome of the token wizard's connect step, carried back to the UI thread.
struct ConnectReport {
    provider: GitProvider,
    token: String,
    clean_url: String,
    message: String,
    conflicts: Vec<String>,
    marker_missing: bool,
    public_repo: bool,
}

fn git_token_secret_id(provider: GitProvider) -> String {
    format!("git-pat-{}", provider.slug())
}

/// Keeps only characters git hosts accept in repository names.
fn sanitize_repo_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .collect()
}

/// Reports whether the machine already has usable git auth (SSH keys or a
/// credential helper), which the Main step prefers over tokens.
fn detect_existing_git_auth() -> Option<String> {
    let ssh = crate::config::home_dir().join(".ssh");
    let has_keys = ["id_ed25519", "id_ecdsa", "id_rsa", "id_dsa"].iter().any(|k| ssh.join(k).exists());
    let mut git_cmd = std::process::Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        git_cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let helper = git_cmd
        .args(["config", "--global", "--get", "credential.helper"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    match (has_keys, helper) {
        (true, Some(h)) => Some(format!("existing git auth detected (SSH keys + helper '{h}')")),
        (true, None) => Some("existing git auth detected (SSH keys in ~/.ssh)".into()),
        (false, Some(h)) => Some(format!("existing git auth detected (credential helper '{h}')")),
        (false, None) => None,
    }
}

/// Worker side of the connect flow: clone on a fresh machine, otherwise link
/// the existing local vault to the remote and sync (conflicts bubble up).
async fn connect_repo_task(
    repo_dir: &Path,
    provider: GitProvider,
    token: &str,
    repo: &RemoteRepo,
) -> Result<ConnectReport> {
    let auth_url = provider.auth_https_url(&repo.https_url, token);
    let message;
    let mut conflicts = Vec::new();
    match git::connect_remote(repo_dir, &auth_url, "n7ssh: connect & sync inventory").await? {
        ConnectOutcome::Cloned => {
            message = format!("Connected & cloned {}", repo.full_name);
        }
        ConnectOutcome::Synced(SyncOutcome::Conflicts(files)) => {
            conflicts = files;
            message = "Connected; merge conflicts need resolution".to_string();
        }
        ConnectOutcome::Synced(SyncOutcome::Synced(m) | SyncOutcome::LocalCommitted(m)) => {
            message = format!("Connected: {m}");
        }
    }
    let marker_missing = !git::has_n7ssh_marker(repo_dir);
    Ok(ConnectReport {
        provider,
        token: token.to_string(),
        clean_url: repo.https_url.clone(),
        message,
        conflicts,
        marker_missing,
        public_repo: !repo.private,
    })
}

pub struct App {
    pub cfg: Config,
    pub theme: Theme,
    pub vault: VaultManager,
    pub git_state: GitState,
    pub rt: tokio::runtime::Runtime,
    waker: Waker,
    clipboard: Clipboard,
    is_crt: bool,

    pub tabs: Vec<SessionTab>,
    pub active_tab: usize,
    next_tab_id: u64,
    next_transfer_id: u64,

    pub focus: Focus,
    pub host_filter: String,
    pub filtering_hosts: bool,
    pub host_selected: usize,
    cached_host_rows: Vec<HostRow>,

    pub modal: Option<Modal>,
    pending_host_save: Option<HostForm>,
    toast: Option<(String, bool, Instant)>,
    drag_hover_file: Option<PathBuf>,

    client_tx: mpsc::UnboundedSender<ClientEvent>,
    client_rx: mpsc::UnboundedReceiver<ClientEvent>,
    git_tx: mpsc::UnboundedSender<GitMsg>,
    git_rx: mpsc::UnboundedReceiver<GitMsg>,

    pub dirty_config: bool,
    pub should_quit: bool,

    // Cached geometry & hit-test maps populated during draw()
    hosts_rect: Rect,
    term_rect: Rect,
    sftp_rect: Rect,
    term_inner: Rect,
    hits: Vec<(Rect, HitAction)>,
    modal_layout: ModalLayout,
    term_selecting: bool,
}

fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height
}

fn collect_upload_ops(root: &std::path::Path) -> Vec<PendingUploadOp> {
    let mut ops = Vec::new();
    let Some(name) = root.file_name().and_then(|s| s.to_str()) else {
        return ops;
    };
    if root.is_file() {
        ops.push(PendingUploadOp::Upload {
            local: root.to_path_buf(),
            rel_remote: name.to_string(),
        });
    } else if root.is_dir() {
        fn walk(dir: &std::path::Path, rel: &str, out: &mut Vec<PendingUploadOp>) {
            out.push(PendingUploadOp::EnsureDir { rel_remote: rel.to_string() });
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let p = entry.path();
                let Some(n) = entry.file_name().to_str().map(str::to_string) else { continue };
                let child_rel = format!("{rel}/{n}");
                if p.is_dir() {
                    walk(&p, &child_rel, out);
                } else if p.is_file() {
                    out.push(PendingUploadOp::Upload {
                        local: p,
                        rel_remote: child_rel,
                    });
                }
            }
        }
        walk(root, name, &mut ops);
    }
    ops
}

fn parse_dropped_paths(text: &str) -> Vec<PathBuf> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    let mut out = Vec::new();
    for tok in tokens {
        let raw = if let Some(rest) = tok.strip_prefix("file://") {
            let decoded = percent_decode(rest);
            decoded.strip_prefix("localhost").unwrap_or(&decoded).to_string()
        } else {
            tok
        };
        let p = PathBuf::from(&raw);
        if p.is_absolute() && p.exists() {
            out.push(p);
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn single_line_paste(s: &str) -> String {
    s.replace("\r\n", " ").replace(['\r', '\n'], " ")
}

impl App {
    pub fn new(cfg: Config, waker: Waker) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let vault = VaultManager::open(cfg.repo_dir.clone())?;
        let extra_themes = vault.store.themes_dir();
        let theme = Theme::load(&cfg.theme, Some(&extra_themes));
        let (client_tx, client_rx) = mpsc::unbounded_channel();
        let (git_tx, git_rx) = mpsc::unbounded_channel();

        let mut app = Self {
            cfg,
            theme,
            vault,
            git_state: GitState::NotInitialized,
            rt,
            waker,
            clipboard: Clipboard::new(),
            is_crt: false,
            tabs: vec![],
            active_tab: 0,
            next_tab_id: 1,
            next_transfer_id: 1,
            focus: Focus::Hosts,
            host_filter: String::new(),
            filtering_hosts: false,
            host_selected: 0,
            cached_host_rows: vec![],
            modal: None,
            pending_host_save: None,
            toast: None,
            drag_hover_file: None,
            client_tx,
            client_rx,
            git_tx,
            git_rx,
            dirty_config: false,
            should_quit: false,
            hosts_rect: Rect::default(),
            term_rect: Rect::default(),
            sftp_rect: Rect::default(),
            term_inner: Rect::new(0, 0, 80, 24),
            hits: Vec::new(),
            modal_layout: ModalLayout::default(),
            term_selecting: false,
        };
        app.cached_host_rows = build_host_rows(&app.vault.hosts, "");
        app.select_first_host();
        app.init_git_async();
        Ok(app)
    }

    fn copy_to_clipboard(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let n = text.chars().count();
        if self.clipboard.copy(text, !self.is_crt) {
            self.notify(format!("Copied {n} char(s) to clipboard"), false);
        } else {
            self.notify("Clipboard unavailable", true);
        }
    }

    fn paste_from_clipboard(&mut self) {
        if let Some(text) = self.clipboard.paste() {
            self.handle_paste(text);
        } else {
            self.notify("Clipboard is empty", false);
        }
    }

    fn init_git_async(&self) {
        let repo = self.cfg.repo_dir.clone();
        // Token mode keeps its credential-embedded URL in .git/config; only
        // re-apply the plain URL when using the machine's existing git auth.
        let remote = (self.cfg.git_provider.is_empty() && !self.cfg.git_remote.trim().is_empty())
            .then(|| self.cfg.git_remote.clone());
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let mut reload = false;
            if let Some(url) = remote.as_deref() {
                if !repo.join(".git").exists() {
                    if let Ok(ConnectOutcome::Cloned) =
                        git::connect_remote(&repo, url, "n7ssh: sync inventory & vault").await
                    {
                        reload = true;
                    }
                } else {
                    let _ = git::init_repo(&repo, Some(url)).await;
                }
            }
            let st = git::status(&repo).await;
            let _ = tx.send(GitMsg::InitDone { status: st, reload });
            waker();
        });
    }

    fn refresh_git_status(&self) {
        let repo = self.cfg.repo_dir.clone();
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let st = git::status(&repo).await;
            let _ = tx.send(GitMsg::Status(st));
            waker();
        });
    }

    pub fn trigger_git_sync(&mut self, msg: &str) {
        self.git_state = GitState::Syncing;
        let repo = self.cfg.repo_dir.clone();
        let remote = (self.cfg.git_provider.is_empty() && !self.cfg.git_remote.trim().is_empty())
            .then(|| self.cfg.git_remote.clone());
        let commit_msg = msg.to_string();
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            if let Some(url) = remote {
                let _ = git::set_remote(&repo, &url).await;
            }
            let res = git::sync(&repo, &commit_msg).await;
            let _ = tx.send(GitMsg::SyncDone(res));
            let st = git::status(&repo).await;
            let _ = tx.send(GitMsg::Status(st));
            waker();
        });
    }

    fn notify(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast = Some((msg.into(), is_err, Instant::now()));
    }

    fn select_first_host(&mut self) {
        if let Some(pos) = self.cached_host_rows.iter().position(|r| matches!(r, HostRow::Host(_))) {
            self.host_selected = pos;
        } else {
            self.host_selected = 0;
        }
    }

    fn selected_host(&self) -> Option<&Host> {
        match self.cached_host_rows.get(self.host_selected) {
            Some(HostRow::Host(idx)) => self.vault.hosts.get(*idx),
            _ => None,
        }
    }

    pub fn tick(&mut self) -> bool {
        let mut changed = false;

        if self.vault.check_autolock(self.cfg.vault_lock_minutes) {
            self.notify("Vault auto-locked due to inactivity", false);
            changed = true;
        }

        if let Some((_, _, t)) = &self.toast
            && t.elapsed() >= Duration::from_secs(6)
        {
            self.toast = None;
            changed = true;
        }

        for ev in drain_client_events(&mut self.client_rx) {
            changed = true;
            self.handle_client_event(ev);
        }

        while let Ok(gm) = self.git_rx.try_recv() {
            changed = true;
            self.handle_git_msg(gm);
        }

        if let Some(tab) = self.tabs.get(self.active_tab)
            && tab.screen.take_dirty()
        {
            changed = true;
        }

        changed
    }

    fn handle_git_msg(&mut self, msg: GitMsg) {
        match msg {
            GitMsg::InitDone { status, reload } => {
                self.git_state = status;
                if reload {
                    let _ = self.vault.reload();
                    self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                    self.select_first_host();
                }
            }
            GitMsg::Status(st) => {
                self.git_state = st;
            }
            GitMsg::SyncDone(Ok(SyncOutcome::Synced(m))) => {
                let _ = self.vault.reload();
                self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                self.notify(m, false);
            }
            GitMsg::SyncDone(Ok(SyncOutcome::LocalCommitted(m))) => {
                self.notify(m, false);
            }
            GitMsg::SyncDone(Ok(SyncOutcome::Conflicts(files))) => {
                self.git_state = GitState::Conflict(files.clone());
                let first = files.first().cloned().unwrap_or_default();
                self.modal = Some(Modal::GitConflict {
                    files,
                    selected: 0,
                    diff: "Loading diff...".into(),
                });
                self.load_conflict_diff(first);
            }
            GitMsg::SyncDone(Err(e)) => {
                self.git_state = GitState::Error(e.to_string());
                self.notify(format!("Git sync failed: {e}"), true);
            }
            GitMsg::ConflictResolved { remaining: Ok(rem) } => {
                if rem.is_empty() {
                    self.modal = None;
                    let _ = self.vault.reload();
                    self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                    self.notify("Git conflicts resolved & synced", false);
                    self.refresh_git_status();
                } else {
                    let first = rem[0].clone();
                    self.modal = Some(Modal::GitConflict {
                        files: rem,
                        selected: 0,
                        diff: "Loading diff...".into(),
                    });
                    self.load_conflict_diff(first);
                }
            }
            GitMsg::ConflictResolved { remaining: Err(e) } => {
                self.notify(format!("Conflict resolution error: {e}"), true);
            }
            GitMsg::DiffLoaded { diff } => {
                if let Some(Modal::GitConflict { diff: d, .. }) = &mut self.modal {
                    *d = diff;
                }
            }
            GitMsg::ReposLoaded { result } => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.busy = None;
                    match result {
                        Ok((user, repos)) => {
                            st.account = user;
                            // Pre-select the first repo carrying the n7ssh marker.
                            st.repo_selected =
                                repos.iter().position(|r| r.is_n7ssh).unwrap_or(0);
                            st.repos = repos;
                            st.repo_scroll = 0;
                            st.step = GitStep::Repos;
                            st.field = 1;
                            st.error = None;
                        }
                        Err(e) => {
                            st.error = Some(e.to_string());
                        }
                    }
                }
            }
            GitMsg::RepoCreated { result } => match result {
                Ok(repo) => {
                    self.notify(format!("Created private repo {}", repo.full_name), false);
                    if let Some(Modal::GitConfig(st)) = &mut self.modal {
                        st.busy = None;
                        st.error = None;
                    }
                    self.git_connect_repo(repo);
                }
                Err(e) => {
                    if let Some(Modal::GitConfig(st)) = &mut self.modal {
                        st.busy = None;
                        st.error = Some(e.to_string());
                    }
                }
            },
            GitMsg::Connected { result } => self.handle_connected(result),
        }
    }

    fn load_conflict_diff(&self, file: String) {
        let repo = self.cfg.repo_dir.clone();
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let diff = git::diff_conflict(&repo, &file).await;
            let _ = tx.send(GitMsg::DiffLoaded { diff });
            waker();
        });
    }

    fn handle_client_event(&mut self, ev: ClientEvent) {
        match ev {
            ClientEvent::Connected { tab_id } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    tab.status = SessionStatus::Connected;
                    if self.cfg.show_sftp_panel {
                        tab.ensure_sftp();
                    }
                }
            }
            ClientEvent::SftpReady { tab_id, tx } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    tab.sftp.tx = Some(tx);
                }
                self.pump_pending_uploads(tab_id);
            }
            ClientEvent::SftpEvent { tab_id, ev } => {
                let mut pump_next = false;
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    match ev {
                        SftpEvent::Listed { path, entries } => {
                            tab.sftp.remote_dir = path;
                            tab.sftp.remote_entries = entries;
                            tab.sftp.remote_selected = 0;
                            pump_next = !tab.sftp.pending_uploads.is_empty();
                        }
                        SftpEvent::Message(m) => {
                            tab.sftp.last_status = m.clone();
                            self.notify(m, false);
                        }
                        SftpEvent::Error(e) => {
                            tab.sftp.last_status = e.clone();
                            self.notify(e, true);
                        }
                        SftpEvent::Transfer(p) => {
                            let finished = p.finished;
                            let ok = p.error.is_none();
                            let done_msg = if finished && ok {
                                Some(format!("Transfer complete: {}", p.name))
                            } else {
                                None
                            };
                            tab.sftp.active_transfer = Some(p);
                            if finished {
                                tab.sftp.active_cancel = None;
                                if ok {
                                    pump_next = true;
                                }
                            }
                            if let Some(m) = done_msg {
                                self.notify(m, false);
                            }
                        }
                        SftpEvent::TextLoaded { remote, content } => {
                            let mut lines: Vec<String> = content.lines().map(String::from).collect();
                            if lines.is_empty() {
                                lines.push(String::new());
                            }
                            self.modal = Some(Modal::QuickEditor {
                                tab_id,
                                remote_path: remote,
                                lines,
                                row: 0,
                                col: 0,
                                scroll: 0,
                                dirty: false,
                            });
                        }
                        SftpEvent::TextSaved { remote } => {
                            self.notify(format!("Saved {remote}"), false);
                        }
                    }
                }
                if pump_next {
                    self.pump_pending_uploads(tab_id);
                }
            }
            ClientEvent::CwdChanged { tab_id, path } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
                    && tab.sftp.follow_cwd
                    && tab.sftp.remote_dir != path
                {
                    tab.sftp.send(SftpCmd::List(path));
                }
            }
            ClientEvent::HostKey(ch) => {
                self.modal = Some(Modal::HostKeyVerify(ch));
            }
            ClientEvent::AuthPrompt(ch) => {
                self.modal = Some(Modal::AuthInput { challenge: ch, input: String::new() });
            }
            ClientEvent::Disconnected { tab_id, reason } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    tab.status = SessionStatus::Disconnected;
                    tab.sftp.tx = None;
                }
                self.notify(reason, false);
            }
            ClientEvent::Error { tab_id, error } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    tab.status = SessionStatus::Error;
                }
                self.notify(error, true);
            }
        }
    }

    fn resolve_connect_spec(&mut self, host_id: &str, depth: usize) -> Result<Option<ConnectSpec>> {
        if depth > 4 {
            anyhow::bail!("ProxyJump chain too deep (possible loop)");
        }
        let Some(host) = self.vault.hosts.iter().find(|h| h.id == host_id).cloned() else {
            anyhow::bail!("host '{host_id}' not found");
        };
        let auth = match &host.auth {
            AuthMethod::Agent => ResolvedAuth::Agent,
            AuthMethod::Prompt => ResolvedAuth::Prompt,
            AuthMethod::KeyFile { path } => ResolvedAuth::KeyFile { path: path.clone(), passphrase: None },
            AuthMethod::Secret { secret_id } => {
                if !self.vault.is_unlocked() {
                    self.open_vault_modal(Some(host_id.to_string()));
                    return Ok(None);
                }
                let payload = self.vault.load_secret(secret_id)?;
                match payload.kind {
                    SecretKind::Password => ResolvedAuth::Password(payload.secret.clone()),
                    SecretKind::PrivateKey => ResolvedAuth::PrivateKeyPem {
                        pem: payload.secret.clone(),
                        passphrase: payload.passphrase.clone(),
                    },
                }
            }
        };
        let jump = match &host.jump_host {
            Some(jid) if !jid.is_empty() => match self.resolve_connect_spec(jid, depth + 1)? {
                Some(spec) => Some(Box::new(spec)),
                None => return Ok(None),
            },
            _ => None,
        };
        Ok(Some(ConnectSpec {
            host_id: host.id,
            host_name: host.name,
            addr: host.host,
            port: host.port,
            user: host.user,
            auth,
            sftp_default_dir: host.sftp_default_dir,
            follow_cwd: host.follow_cwd,
            jump,
            known_hosts_override: None,
            trust_any_host_key_for_test: false,
        }))
    }

    pub fn connect_host(&mut self, host_id: &str) {
        let spec = match self.resolve_connect_spec(host_id, 0) {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(e) => {
                self.notify(format!("Connect error: {e}"), true);
                return;
            }
        };
        let tab_id = self.next_tab_id;
        self.next_tab_id += 1;
        let cols = self.term_inner.width.max(40);
        let rows = self.term_inner.height.max(12);
        let screen = VteScreen::new(cols, rows);
        let open_sftp = self.cfg.show_sftp_panel;
        let shell_tx = spawn_session(
            self.rt.handle(),
            tab_id,
            spec.clone(),
            screen.clone(),
            cols,
            rows,
            open_sftp,
            self.client_tx.clone(),
            self.waker.clone(),
        );
        let sftp = SftpState::new(spec.follow_cwd);
        let tab = SessionTab {
            id: tab_id,
            host_id: spec.host_id.clone(),
            title: spec.host_name.clone(),
            status: SessionStatus::Connecting,
            spec,
            screen,
            shell_tx,
            sftp,
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus = Focus::Terminal;
    }

    pub fn handle_event(&mut self, ev: Event) {
        match ev {
            Event::Quit => self.quit(),
            Event::Redraw => {}
            Event::Paste(text) => self.handle_paste(text),
            Event::Key(k) => self.handle_key(k),
            Event::Mouse(m) => self.handle_mouse(m),
            Event::HoveredFile(path) => {
                self.drag_hover_file = Some(path);
            }
            Event::HoveredFileCancelled => {
                self.drag_hover_file = None;
            }
            Event::DroppedFile(path) => {
                self.drag_hover_file = None;
                self.handle_dropped_file(path);
            }
        }
    }

    fn handle_dropped_file(&mut self, path: PathBuf) {
        // Smart drop into Host Editor or Secret Manager fills the SSH key path directly
        if let Some(Modal::HostEditor(form)) = &mut self.modal {
            let msg = if path.is_file() {
                if form.auth_idx != 5 {
                    form.auth_idx = 2;
                }
                form.auth_value = portable_path(&path);
                form.field = 6;
                form.error = None;
                Ok(format!("Key file selected: {}", form.auth_value))
            } else {
                Err("Drop a private key file (not a directory)")
            };
            match msg {
                Ok(m) => self.notify(m, false),
                Err(e) => self.notify(e, true),
            }
            return;
        }
        if let Some(Modal::SecretManager { creating: Some(sf), .. }) = &mut self.modal {
            let msg = if path.is_file() {
                sf.kind = SecretKind::PrivateKey;
                sf.value = portable_path(&path);
                if sf.id.trim().is_empty() {
                    sf.id = path.file_stem().and_then(|s| s.to_str()).unwrap_or("ssh-key").to_string();
                }
                if sf.label.trim().is_empty() {
                    sf.label = path.file_name().and_then(|s| s.to_str()).unwrap_or("ssh-key").to_string();
                }
                sf.field = 3;
                sf.error = None;
                Ok(format!("Key file loaded: {}", sf.value))
            } else {
                Err("Drop a private key file (not a directory)")
            };
            match msg {
                Ok(m) => self.notify(m, false),
                Err(e) => self.notify(e, true),
            }
            return;
        }

        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            self.notify("Connect to an SSH host first to upload dropped files via SFTP", true);
            return;
        };
        let tab_id = tab.id;
        let ops = collect_upload_ops(&path);
        if ops.is_empty() {
            self.notify(format!("Nothing to upload from '{}'", path.display()), true);
            return;
        }
        if !self.cfg.show_sftp_panel {
            self.cfg.show_sftp_panel = true;
        }
        tab.ensure_sftp();
        let added_files = ops.iter().filter(|o| matches!(o, PendingUploadOp::Upload { .. })).count();
        for op in ops {
            tab.sftp.pending_uploads.push_back(op);
        }
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("item").to_string();
        let pending_files = tab
            .sftp
            .pending_uploads
            .iter()
            .filter(|o| matches!(o, PendingUploadOp::Upload { .. }))
            .count();
        self.notify(
            if added_files > 1 {
                format!("Queued folder '{fname}' ({added_files} files) for SFTP upload")
            } else if pending_files > 1 {
                format!("Queued '{fname}' for SFTP upload ({pending_files} pending)")
            } else {
                format!("Uploading '{fname}' via SFTP...")
            },
            false,
        );
        self.pump_pending_uploads(tab_id);
    }

    fn pump_pending_uploads(&mut self, tab_id: u64) {
        let next_upload = {
            let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
                return;
            };
            if tab.sftp.tx.is_none() || tab.sftp.active_cancel.is_some() || tab.sftp.remote_dir == "." {
                return;
            }
            let base = tab.sftp.remote_dir.clone();
            loop {
                match tab.sftp.pending_uploads.pop_front() {
                    Some(PendingUploadOp::EnsureDir { rel_remote }) => {
                        tab.sftp.send(SftpCmd::EnsureDir(join_remote(&base, &rel_remote)));
                    }
                    Some(PendingUploadOp::Upload { local, rel_remote }) => {
                        break Some((local, join_remote(&base, &rel_remote)));
                    }
                    None => break None,
                }
            }
        };
        if let Some((local, remote)) = next_upload {
            let id = self.next_transfer_id;
            self.next_transfer_id += 1;
            let cancel = Arc::new(AtomicBool::new(false));
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.sftp.active_cancel = Some(cancel.clone());
                tab.sftp.send(SftpCmd::Upload {
                    id,
                    local,
                    remote,
                    cancel,
                });
            }
        }
    }

    fn quit(&mut self) {
        for tab in &self.tabs {
            tab.close();
        }
        let _ = self.cfg.save();
        self.should_quit = true;
    }

    fn handle_paste(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        if let Some(modal) = &mut self.modal {
            match modal {
                Modal::VaultUnlock { creating, pass, confirm, focus_confirm, .. } => {
                    let target = if *creating && *focus_confirm { confirm } else { pass };
                    target.push_str(&single_line_paste(&text));
                }
                Modal::TotpSyncPassphrase { pass, confirm, focus_confirm, .. } => {
                    let target = if *focus_confirm { confirm } else { pass };
                    target.push_str(&single_line_paste(&text));
                }
                Modal::VaultTotpSetup { code, .. } => {
                    let digits: String = single_line_paste(&text)
                        .chars()
                        .filter(|c| c.is_ascii_digit())
                        .collect();
                    for c in digits.chars() {
                        if code.len() < 6 {
                            code.push(c);
                        }
                    }
                }
                Modal::VaultTotpUnlock { code, secret_input, need_secret, focus_secret, .. } => {
                    let cleaned = single_line_paste(&text);
                    if *need_secret && *focus_secret {
                        let trimmed = cleaned.trim();
                        if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
                            code.clear();
                            code.push_str(trimmed);
                            *focus_secret = false;
                        } else if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
                            if let Ok(parsed) = totp::parse_secret_input(trimmed) {
                                secret_input.clear();
                                secret_input.push_str(&parsed);
                            } else {
                                secret_input.push_str(trimmed);
                            }
                        } else {
                            secret_input.push_str(&cleaned);
                        }
                    } else {
                        let digits: String = cleaned.chars().filter(|c| c.is_ascii_digit()).collect();
                        for c in digits.chars() {
                            if code.len() < 6 {
                                code.push(c);
                            }
                        }
                    }
                }
                Modal::HostEditor(form) => {
                    let multiline_key = form.auth_idx == 5 && form.field == 6;
                    if let Some(b) = form.active_buf_mut() {
                        if multiline_key {
                            b.push_str(&text.replace("\r\n", "\n"));
                        } else {
                            b.push_str(&single_line_paste(&text));
                        }
                    }
                }
                Modal::SecretPicker(st) => {
                    st.query.push_str(&single_line_paste(&text));
                    st.selected = 0;
                }
                Modal::SecretManager { creating: Some(sf), .. } => {
                    let multiline_key = sf.field == 3 && sf.kind == SecretKind::PrivateKey;
                    if let Some(b) = sf.active_buf_mut() {
                        if multiline_key {
                            b.push_str(&text.replace("\r\n", "\n"));
                        } else {
                            b.push_str(&single_line_paste(&text));
                        }
                    }
                }
                Modal::FilePicker(fp) if fp.filtering => {
                    fp.filter.push_str(&single_line_paste(&text));
                    fp.selected = fp.selected.min(fp.visible().len());
                }
                Modal::AuthInput { input, .. } => {
                    input.push_str(&single_line_paste(&text));
                }
                Modal::SftpPrompt { kind, input, browse_focused } => {
                    if !matches!(kind, SftpPromptKind::DeleteConfirm { .. }) {
                        *browse_focused = false;
                        input.push_str(&single_line_paste(&text));
                    }
                }
                Modal::GitConfig(st) => {
                    let text = single_line_paste(&text);
                    match st.step {
                        GitStep::Main if st.field == 0 => st.remote.push_str(&text),
                        GitStep::Token if st.field == 1 => st.token.push_str(&text),
                        GitStep::Repos if st.field == 0 => {
                            st.repo_filter.push_str(&text);
                            st.repo_selected = 0;
                            st.repo_scroll = 0;
                        }
                        GitStep::Repos if st.field == 2 => {
                            st.new_name.push_str(&sanitize_repo_name(&text));
                        }
                        _ => {}
                    }
                }
                Modal::QuickEditor { lines, row, col, dirty, .. } => {
                    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
                    let parts: Vec<&str> = normalized.split('\n').collect();
                    if let Some(cur) = lines.get(*row).cloned() {
                        let chars: Vec<char> = cur.chars().collect();
                        let c = (*col).min(chars.len());
                        let left: String = chars[..c].iter().collect();
                        let right: String = chars[c..].iter().collect();
                        if parts.len() == 1 {
                            lines[*row] = format!("{left}{}{right}", parts[0]);
                            *col = c + parts[0].chars().count();
                        } else {
                            lines[*row] = format!("{left}{}", parts[0]);
                            let mid_end = parts.len() - 1;
                            for (i, part) in parts[1..mid_end].iter().enumerate() {
                                lines.insert(*row + 1 + i, (*part).to_string());
                            }
                            let last = parts[mid_end];
                            lines.insert(*row + mid_end, format!("{last}{right}"));
                            *row += mid_end;
                            *col = last.chars().count();
                        }
                        *dirty = true;
                    }
                }
                _ => {}
            }
            return;
        }

        if self.focus == Focus::Hosts && self.filtering_hosts {
            self.host_filter.push_str(&single_line_paste(&text));
            self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
            self.select_first_host();
            return;
        }

        // In --tui mode, terminals deliver dragged files as bracketed paste of file paths/URIs.
        if self.focus == Focus::SftpRemote && !self.tabs.is_empty() {
            let paths = parse_dropped_paths(&text);
            if !paths.is_empty() {
                for p in paths {
                    self.handle_dropped_file(p);
                }
                return;
            }
        }

        if self.focus == Focus::Terminal
            && let Some(tab) = self.tabs.get(self.active_tab)
        {
            tab.screen.clear_selection();
            if tab.screen.bracketed_paste() {
                let mut bytes = Vec::with_capacity(text.len() + 12);
                bytes.extend_from_slice(b"\x1b[200~");
                bytes.extend_from_slice(text.as_bytes());
                bytes.extend_from_slice(b"\x1b[201~");
                tab.send_bytes(bytes);
            } else {
                tab.send_bytes(text.into_bytes());
            }
        }
    }

    fn execute_hit(&mut self, act: HitAction, double: bool) {
        match act {
            HitAction::ShowHelp => {
                self.modal = Some(Modal::Help);
            }
            HitAction::ToggleHosts => self.toggle_hosts_panel(),
            HitAction::ToggleSftp => self.toggle_sftp_panel(),
            HitAction::OpenGitConfig => self.open_git_config(),
            HitAction::GitSync => self.action_git_sync(),
            HitAction::OpenSettings => {
                self.modal = Some(Modal::Settings { selected: 0 });
            }
            HitAction::ToggleVaultLock => self.action_toggle_vault_lock(),
            HitAction::ToggleCrt => {
                self.cfg.crt_effect = !self.cfg.crt_effect;
                self.dirty_config = true;
                let _ = self.cfg.save();
            }
            HitAction::CycleFocus => self.cycle_focus(1),
            HitAction::Quit => self.quit(),
            HitAction::ClearToast => {
                self.toast = None;
            }
            HitAction::SelectTab(i) => {
                if i < self.tabs.len() {
                    self.active_tab = i;
                    self.focus = Focus::Terminal;
                }
            }
            HitAction::CloseTab(i) => self.close_tab_at(i),
            HitAction::HostFilterFocus => {
                self.focus = Focus::Hosts;
                self.filtering_hosts = true;
            }
            HitAction::HostRow(row_i) => {
                self.focus = Focus::Hosts;
                self.filtering_hosts = false;
                if row_i < self.cached_host_rows.len() {
                    self.host_selected = row_i;
                    if double
                        && let Some(HostRow::Host(idx)) = self.cached_host_rows.get(row_i)
                        && let Some(id) = self.vault.hosts.get(*idx).map(|h| h.id.clone())
                    {
                        self.connect_host(&id);
                    }
                }
            }
            HitAction::HostAdd => {
                self.modal = Some(Modal::HostEditor(HostForm::new_empty()));
            }
            HitAction::HostEdit => {
                if let Some(h) = self.selected_host().cloned() {
                    self.modal = Some(Modal::HostEditor(HostForm::from_host(&h)));
                } else {
                    self.notify("Select a host to edit", false);
                }
            }
            HitAction::HostDelete => self.delete_selected_host(),
            HitAction::OpenSecrets => {
                self.modal = Some(Modal::SecretManager { selected: 0, creating: None });
            }
            HitAction::ImportSshConfig => self.import_ssh_config(),
            HitAction::ConnectSelectedHost => {
                if let Some(id) = self.selected_host().map(|h| h.id.clone()) {
                    self.connect_host(&id);
                } else {
                    self.notify("No host selected — add or import a host first", false);
                }
            }
            HitAction::SftpToggleCwd => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.sftp.follow_cwd = !tab.sftp.follow_cwd;
                }
            }
            HitAction::SftpGoPath => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_go_path();
            }
            HitAction::SftpRemoteRow(row_i) => {
                self.focus = Focus::SftpRemote;
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max_row = tab.sftp.visible_remote().len();
                    if row_i <= max_row {
                        tab.sftp.remote_selected = row_i;
                        if double {
                            self.sftp_remote_activate();
                        }
                    }
                }
            }
            HitAction::SftpUpload => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_upload_prompt();
            }
            HitAction::SftpDownload => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_download();
            }
            HitAction::SftpMkdir => {
                self.focus = Focus::SftpRemote;
                self.modal = Some(Modal::SftpPrompt {
                    kind: SftpPromptKind::Mkdir,
                    input: String::new(),
                    browse_focused: false,
                });
            }
            HitAction::SftpEdit => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_edit();
            }
            HitAction::SftpRename => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_rename();
            }
            HitAction::SftpDelete => {
                self.focus = Focus::SftpRemote;
                self.action_sftp_delete();
            }
            HitAction::SftpCancelTransfer => {
                self.cancel_sftp_transfer();
            }
        }
    }

    fn handle_mouse(&mut self, m: MouseEv) {
        if self.modal.is_some() {
            self.handle_modal_mouse(m);
            return;
        }

        match m.kind {
            MouseKind::Down(Button::Left) => {
                // Check registered clickable UI elements first (top bar, tabs, bottom menu, buttons, rows)
                if let Some((_, act)) = self.hits.iter().find(|(r, _)| rect_contains(*r, m.x, m.y)).copied() {
                    self.execute_hit(act, m.double);
                    return;
                }

                // Terminal drag-selection & double-click word-selection
                if rect_contains(self.term_inner, m.x, m.y) {
                    self.focus = Focus::Terminal;
                    self.filtering_hosts = false;
                    if let Some(tab) = self.tabs.get(self.active_tab) {
                        let col = (m.x - self.term_inner.x) as usize;
                        let row = (m.y - self.term_inner.y) as usize;
                        if m.double {
                            tab.screen.select_word(col, row);
                            if let Some(sel) = tab.screen.selected_text() {
                                self.copy_to_clipboard(&sel);
                            }
                            self.term_selecting = false;
                        } else {
                            tab.screen.start_selection(col, row);
                            self.term_selecting = true;
                        }
                    }
                    return;
                }

                // Fallback: focus whichever pane was clicked
                if self.cfg.show_hosts_panel && rect_contains(self.hosts_rect, m.x, m.y) {
                    self.focus = Focus::Hosts;
                } else if self.cfg.show_sftp_panel && rect_contains(self.sftp_rect, m.x, m.y) {
                    self.focus = Focus::SftpRemote;
                } else if rect_contains(self.term_rect, m.x, m.y) {
                    self.focus = Focus::Terminal;
                }
            }
            MouseKind::Drag(Button::Left) => {
                if self.term_selecting
                    && self.term_inner.width > 0
                    && self.term_inner.height > 0
                    && let Some(tab) = self.tabs.get(self.active_tab)
                {
                    let cx = m.x.clamp(self.term_inner.x, self.term_inner.x + self.term_inner.width - 1);
                    let cy = m.y.clamp(self.term_inner.y, self.term_inner.y + self.term_inner.height - 1);
                    tab.screen.update_selection((cx - self.term_inner.x) as usize, (cy - self.term_inner.y) as usize);
                }
            }
            MouseKind::Up(Button::Left) => {
                if self.term_selecting {
                    self.term_selecting = false;
                    let selected = self
                        .tabs
                        .get(self.active_tab)
                        .and_then(|t| t.screen.selected_text());
                    if let Some(text) = selected {
                        self.copy_to_clipboard(&text);
                    }
                }
            }
            MouseKind::Down(Button::Middle) => {
                // Middle-click a tab to close it
                if let Some((_, HitAction::SelectTab(i))) =
                    self.hits.iter().find(|(r, _)| rect_contains(*r, m.x, m.y)).copied()
                {
                    self.close_tab_at(i);
                    return;
                }
                // Middle-click inside terminal pastes clipboard
                if rect_contains(self.term_rect, m.x, m.y) {
                    self.focus = Focus::Terminal;
                    self.paste_from_clipboard();
                }
            }
            MouseKind::Down(Button::Right) => {
                if rect_contains(self.term_rect, m.x, m.y) {
                    self.focus = Focus::Terminal;
                    let sel = self
                        .tabs
                        .get(self.active_tab)
                        .and_then(|t| {
                            let s = t.screen.selected_text();
                            if s.is_some() {
                                t.screen.clear_selection();
                            }
                            s
                        });
                    if let Some(text) = sel {
                        self.copy_to_clipboard(&text);
                    } else {
                        self.paste_from_clipboard();
                    }
                }
            }
            MouseKind::Wheel(delta) => {
                if rect_contains(self.term_rect, m.x, m.y)
                    && let Some(tab) = self.tabs.get(self.active_tab)
                {
                    tab.screen.scroll_lines(delta);
                } else if self.cfg.show_hosts_panel && rect_contains(self.hosts_rect, m.x, m.y) {
                    self.move_host_selection(delta);
                } else if self.cfg.show_sftp_panel && rect_contains(self.sftp_rect, m.x, m.y)
                    && let Some(tab) = self.tabs.get_mut(self.active_tab)
                {
                    let max = tab.sftp.visible_remote().len();
                    tab.sftp.remote_selected =
                        (tab.sftp.remote_selected as i32 + delta).clamp(0, max as i32) as usize;
                }
            }
            _ => {}
        }
    }

    fn handle_modal_mouse(&mut self, m: MouseEv) {
        match m.kind {
            MouseKind::Down(Button::Right) | MouseKind::Down(Button::Middle) => {
                if rect_contains(self.modal_layout.popup, m.x, m.y) {
                    self.paste_from_clipboard();
                }
            }
            MouseKind::Wheel(delta) => {
                if let Some(modal) = &mut self.modal {
                    match modal {
                        Modal::FilePicker(fp) => {
                            let max = fp.visible().len();
                            fp.selected = (fp.selected as i32 + delta).clamp(0, max as i32) as usize;
                        }
                        Modal::QuickEditor { lines, row, col, scroll, .. } => {
                            let max_row = lines.len().saturating_sub(1);
                            *row = (*row as i32 + delta).clamp(0, max_row as i32) as usize;
                            *col = (*col).min(lines[*row].chars().count());
                            if *row < *scroll {
                                *scroll = *row;
                            } else if *row >= *scroll + 18 {
                                *scroll = row.saturating_sub(17);
                            }
                        }
                        Modal::Settings { selected } => {
                            *selected = (*selected as i32 + delta).clamp(0, 7) as usize;
                        }
                        Modal::SecretPicker(st) => {
                            let max = st.filtered(&self.vault.secrets).len().saturating_sub(1);
                            st.selected = (st.selected as i32 + delta).clamp(0, max as i32) as usize;
                        }
                        Modal::SecretManager { selected, creating: None } => {
                            let max = self.vault.secrets.len().saturating_sub(1);
                            *selected = (*selected as i32 + delta).clamp(0, max as i32) as usize;
                        }
                        _ => {}
                    }
                }
            }
            MouseKind::Down(Button::Left) => {
                // Click outside modal dismisses non-security modals
                if self.modal_layout.popup.width > 0 && !rect_contains(self.modal_layout.popup, m.x, m.y) {
                    self.dismiss_modal_if_cancelable();
                    return;
                }
                let hit = self
                    .modal_layout
                    .hits
                    .iter()
                    .find(|(r, _)| rect_contains(*r, m.x, m.y))
                    .copied();
                if let Some((rect, click)) = hit {
                    self.execute_modal_click(click, rect, m);
                }
            }
            _ => {}
        }
    }

    fn dismiss_modal_if_cancelable(&mut self) {
        let Some(modal) = self.modal.take() else { return };
        match modal {
            Modal::HostKeyVerify(_) | Modal::AuthInput { .. } => {
                // Keep security / auth challenges open until explicitly accepted/cancelled
                self.modal = Some(modal);
            }
            Modal::FilePicker(fp) => self.cancel_file_picker(fp),
            Modal::SecretPicker(st) => self.cancel_secret_picker(st),
            Modal::VaultUnlock { .. }
            | Modal::VaultTotpSetup { .. }
            | Modal::VaultTotpUnlock { .. } => {
                self.pending_host_save = None;
            }
            Modal::Settings { .. } => {
                let _ = self.cfg.save();
            }
            _ => {}
        }
    }

    fn cancel_secret_picker(&mut self, st: SecretPickerState) {
        let mut form = st.form;
        form.auth_idx = 1;
        form.field = 6;
        form.browse_focused = false;
        self.modal = Some(Modal::HostEditor(form));
    }

    fn activate_secret_picker_row(&mut self) {
        let Some(Modal::SecretPicker(mut st)) = self.modal.take() else { return };
        let chosen = st.filtered(&self.vault.secrets).get(st.selected).map(|s| s.id.clone());
        match chosen {
            Some(id) => {
                st.form.auth_idx = 1;
                st.form.field = 6;
                st.form.auth_value = id;
                st.form.browse_focused = false;
                st.form.error = None;
                self.modal = Some(Modal::HostEditor(st.form));
            }
            None => self.modal = Some(Modal::SecretPicker(st)),
        }
    }

    fn cancel_file_picker(&mut self, fp: FilePickerState) {
        match fp.target {
            FilePickerTarget::HostKeyFile(form) => {
                self.modal = Some(Modal::HostEditor(form));
            }
            FilePickerTarget::SecretKeyFile { selected, form } => {
                self.modal = Some(Modal::SecretManager { selected, creating: Some(form) });
            }
            FilePickerTarget::SftpUpload => {}
        }
    }

    fn activate_file_picker_row(&mut self) {
        let Some(Modal::FilePicker(mut fp)) = self.modal.take() else { return };
        if fp.selected == 0 {
            fp.go_parent();
            self.modal = Some(Modal::FilePicker(fp));
            return;
        }
        let chosen = fp.visible().get(fp.selected - 1).cloned().cloned();
        let Some(entry) = chosen else {
            self.modal = Some(Modal::FilePicker(fp));
            return;
        };
        if entry.is_dir {
            fp.set_dir(entry.path);
            self.modal = Some(Modal::FilePicker(fp));
            return;
        }
        // Picked a file!
        match fp.target {
            FilePickerTarget::HostKeyFile(mut form) => {
                form.auth_value = portable_path(&entry.path);
                form.field = 6;
                form.browse_focused = false;
                form.error = None;
                self.modal = Some(Modal::HostEditor(form));
            }
            FilePickerTarget::SecretKeyFile { selected, mut form } => {
                form.value = portable_path(&entry.path);
                if form.id.trim().is_empty() {
                    let stem = entry.path.file_stem().and_then(|s| s.to_str()).unwrap_or("ssh-key");
                    form.id = stem.to_string();
                }
                if form.label.trim().is_empty() {
                    form.label = entry.name.clone();
                }
                form.field = 3;
                form.browse_focused = false;
                form.error = None;
                self.modal = Some(Modal::SecretManager { selected, creating: Some(form) });
            }
            FilePickerTarget::SftpUpload => {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    let remote = join_remote(&tab.sftp.remote_dir, &entry.name);
                    self.start_upload(entry.path, remote);
                }
            }
        }
    }

    fn execute_modal_click(&mut self, click: ModalClick, hit_rect: Rect, m: MouseEv) {
        match click {
            ModalClick::Close => {
                let Some(modal) = self.modal.take() else { return };
                match modal {
                    Modal::VaultUnlock { .. }
                    | Modal::VaultTotpSetup { .. }
                    | Modal::VaultTotpUnlock { .. } => {
                        self.pending_host_save = None;
                    }
                    Modal::FilePicker(fp) => self.cancel_file_picker(fp),
                    Modal::SecretPicker(st) => self.cancel_secret_picker(st),
                    Modal::AuthInput { challenge, .. } => {
                        let _ = challenge.reply.send(None);
                    }
                    Modal::HostKeyVerify(ch) => {
                        let _ = ch.reply.send(false);
                    }
                    Modal::Settings { .. } => {
                        let _ = self.cfg.save();
                    }
                    _ => {}
                }
            }
            ModalClick::VaultField(confirm) => {
                if let Some(Modal::VaultUnlock { focus_confirm, .. }) = &mut self.modal {
                    *focus_confirm = confirm;
                }
            }
            ModalClick::VaultTotpFocus(is_secret) => {
                if let Some(Modal::VaultTotpUnlock { focus_secret, need_secret, .. }) = &mut self.modal {
                    *focus_secret = *need_secret && is_secret;
                }
            }
            ModalClick::VaultTotpToggleSecret => {
                if let Some(Modal::VaultTotpUnlock { need_secret, focus_secret, error, .. }) = &mut self.modal {
                    *need_secret = true;
                    *focus_secret = true;
                    *error = None;
                }
            }
            ModalClick::VaultTotpCopySecret => {
                let sec = match &self.modal {
                    Some(Modal::VaultTotpSetup { secret, .. })
                    | Some(Modal::VaultTotpBackup { secret, .. }) => Some(secret.clone()),
                    _ => None,
                };
                if let Some(s) = sec {
                    self.copy_to_clipboard(&s);
                }
            }
            ModalClick::VaultTotpCopyUri => {
                let u = match &self.modal {
                    Some(Modal::VaultTotpSetup { uri, .. })
                    | Some(Modal::VaultTotpBackup { uri, .. }) => Some(uri.clone()),
                    _ => None,
                };
                if let Some(s) = u {
                    self.copy_to_clipboard(&s);
                }
            }
            ModalClick::VaultTotpSyncSecret => {
                self.handle_modal_key(KeyEv { key: Key::Char('s'), mods: Default::default() });
            }
            ModalClick::VaultTotpRemoveSynced => {
                self.handle_modal_key(KeyEv { key: Key::Char('x'), mods: Default::default() });
            }
            ModalClick::TotpSyncPassFocus(focus) => {
                if let Some(Modal::TotpSyncPassphrase { focus_confirm, .. }) = &mut self.modal {
                    *focus_confirm = focus;
                }
            }
            ModalClick::TotpSyncPassSubmit => {
                self.handle_modal_key(KeyEv { key: Key::Enter, mods: Default::default() });
            }
            ModalClick::VaultSubmit => {
                self.handle_modal_key(KeyEv { key: Key::Enter, mods: Default::default() });
            }
            ModalClick::HostField(i) => {
                if let Some(Modal::HostEditor(form)) = &mut self.modal {
                    form.field = i;
                    form.browse_focused = false;
                }
            }
            ModalClick::HostCycleAuth(dir) => {
                if let Some(Modal::HostEditor(form)) = &mut self.modal {
                    form.field = 5;
                    form.browse_focused = false;
                    form.auth_idx = ((form.auth_idx as i32 + dir).rem_euclid(6)) as usize;
                }
            }
            ModalClick::HostBrowseKey => {
                if let Some(Modal::HostEditor(mut form)) = self.modal.take() {
                    form.browse_focused = false;
                    let cur = form.auth_value.clone();
                    self.modal = Some(Modal::FilePicker(FilePickerState::open_for_key(
                        " SELECT SSH PRIVATE KEY ",
                        &cur,
                        FilePickerTarget::HostKeyFile(form),
                    )));
                }
            }
            ModalClick::HostBrowseSecret => {
                if let Some(Modal::HostEditor(mut form)) = self.modal.take() {
                    form.browse_focused = false;
                    let st = SecretPickerState::open_for_host(form, &self.vault.secrets);
                    self.modal = Some(Modal::SecretPicker(st));
                }
            }
            ModalClick::HostSyncKeyToVault => {
                if let Some(Modal::HostEditor(form)) = &mut self.modal {
                    form.auth_idx = 5;
                    form.field = 7;
                    form.browse_focused = false;
                    form.error = None;
                }
                self.notify("Switched to Vault Key — press Ctrl+S to encrypt & sync", false);
            }
            ModalClick::HostSave => {
                self.save_host_editor();
            }
            ModalClick::SecretPickerRow(i) => {
                if let Some(Modal::SecretPicker(st)) = &mut self.modal {
                    st.selected = i;
                }
                if m.double {
                    self.activate_secret_picker_row();
                }
            }
            ModalClick::SecretPickerSelect => {
                self.activate_secret_picker_row();
            }
            ModalClick::SecretRow(i) => {
                if let Some(Modal::SecretManager { selected, .. }) = &mut self.modal {
                    *selected = i;
                }
            }
            ModalClick::SecretAdd => {
                if let Some(Modal::SecretManager { creating, .. }) = &mut self.modal {
                    if !self.vault.is_unlocked() {
                        self.notify("Unlock the vault first ([u])", true);
                    } else {
                        *creating = Some(SecretForm::new());
                    }
                }
            }
            ModalClick::SecretDelete => {
                self.handle_modal_key(KeyEv { key: Key::Char('d'), mods: Default::default() });
            }
            ModalClick::SecretUnlock => {
                self.open_vault_modal(None);
            }
            ModalClick::SecretSyncLocalKeys => {
                self.sync_local_keys_to_vault();
            }
            ModalClick::SecretTotpBackup => {
                self.open_totp_backup_modal();
            }
            ModalClick::SecretFormField(i) => {
                if let Some(Modal::SecretManager { creating: Some(sf), .. }) = &mut self.modal {
                    sf.field = i;
                    sf.browse_focused = false;
                }
            }
            ModalClick::SecretToggleKind => {
                if let Some(Modal::SecretManager { creating: Some(sf), .. }) = &mut self.modal {
                    sf.field = 2;
                    sf.browse_focused = false;
                    sf.kind = match sf.kind {
                        SecretKind::Password => SecretKind::PrivateKey,
                        SecretKind::PrivateKey => SecretKind::Password,
                    };
                }
            }
            ModalClick::SecretBrowseKey => {
                if let Some(Modal::SecretManager { selected, creating: Some(mut form) }) = self.modal.take() {
                    form.browse_focused = false;
                    let cur = form.value.clone();
                    self.modal = Some(Modal::FilePicker(FilePickerState::open_for_key(
                        " SELECT PRIVATE KEY TO ENCRYPT ",
                        &cur,
                        FilePickerTarget::SecretKeyFile { selected, form },
                    )));
                }
            }
            ModalClick::SecretSave => {
                self.save_secret_form();
            }
            ModalClick::SecretBack => {
                if let Some(Modal::SecretManager { creating, .. }) = &mut self.modal {
                    *creating = None;
                }
            }
            ModalClick::HostKeyAccept(accept) => {
                if let Some(Modal::HostKeyVerify(ch)) = self.modal.take() {
                    let _ = ch.reply.send(accept);
                }
            }
            ModalClick::AuthSubmit => {
                if let Some(Modal::AuthInput { challenge, input }) = self.modal.take() {
                    let _ = challenge.reply.send(Some(input));
                }
            }
            ModalClick::SftpPromptInput => {
                if let Some(Modal::SftpPrompt { browse_focused, .. }) = &mut self.modal {
                    *browse_focused = false;
                }
            }
            ModalClick::SftpPromptSubmit => {
                if let Some(Modal::SftpPrompt { browse_focused, .. }) = &mut self.modal {
                    *browse_focused = false;
                }
                self.handle_modal_key(KeyEv { key: Key::Enter, mods: Default::default() });
            }
            ModalClick::SftpPromptBrowse => {
                let cur = match &self.modal {
                    Some(Modal::SftpPrompt { input, .. }) => input.clone(),
                    _ => String::new(),
                };
                self.modal = Some(Modal::FilePicker(FilePickerState::open_for_upload(
                    &cur,
                    &self.cfg.download_dir,
                )));
            }
            ModalClick::SftpDeleteConfirm(yes) => {
                self.handle_modal_key(KeyEv {
                    key: Key::Char(if yes { 'y' } else { 'n' }),
                    mods: Default::default(),
                });
            }
            ModalClick::QuickEditorCell { row: target_row, .. } => {
                if let Some(Modal::QuickEditor { lines, row, col, .. }) = &mut self.modal
                    && target_row < lines.len()
                {
                    *row = target_row;
                    let text_col = m.x.saturating_sub(hit_rect.x + 5) as usize;
                    *col = text_col.min(lines[*row].chars().count());
                }
            }
            ModalClick::QuickEditorSave => {
                self.handle_modal_key(KeyEv {
                    key: Key::Char('s'),
                    mods: crate::input::Mods { ctrl: true, ..Default::default() },
                });
            }
            ModalClick::QuickEditorCopy => {
                if let Some(Modal::QuickEditor { lines, .. }) = &self.modal {
                    let body = lines.join("\n");
                    self.copy_to_clipboard(&body);
                }
            }
            ModalClick::QuickEditorPaste => {
                self.paste_from_clipboard();
            }
            ModalClick::GitConflictRow(i) => {
                let next_file = if let Some(Modal::GitConflict { files, selected, .. }) = &mut self.modal {
                    *selected = i.min(files.len().saturating_sub(1));
                    files.get(*selected).cloned()
                } else {
                    None
                };
                if let Some(f) = next_file {
                    self.load_conflict_diff(f);
                }
            }
            ModalClick::GitConflictKeepLocal => {
                self.handle_modal_key(KeyEv { key: Key::Char('l'), mods: Default::default() });
            }
            ModalClick::GitConflictTakeRemote => {
                self.handle_modal_key(KeyEv { key: Key::Char('r'), mods: Default::default() });
            }
            ModalClick::GitConflictAbort => {
                self.handle_modal_key(KeyEv { key: Key::Char('a'), mods: Default::default() });
            }
            ModalClick::GitConfigField(f) => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.field = f;
                }
            }
            ModalClick::GitConfigToggleAutoSync => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.field = 1;
                    st.auto_sync = !st.auto_sync;
                }
            }
            ModalClick::GitConfigSave => {
                self.save_git_config(false);
            }
            ModalClick::GitConfigSaveAndSync => {
                self.save_git_config(true);
            }
            ModalClick::GitOpenTokenWizard => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.step = GitStep::Token;
                    st.field = if st.token.is_empty() { 1 } else { 3 };
                    st.error = None;
                }
            }
            ModalClick::GitProviderCycle(dir) => {
                let mut provider = None;
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.provider = st.provider.cycle(dir);
                    st.field = 0;
                    st.account.clear();
                    st.error = None;
                    provider = Some(st.provider);
                }
                if let Some(p) = provider {
                    let id = git_token_secret_id(p);
                    let available = self.vault.is_unlocked() && self.vault.secrets.iter().any(|s| s.id == id);
                    if let Some(Modal::GitConfig(st)) = &mut self.modal {
                        st.saved_token_available = available;
                    }
                }
            }
            ModalClick::GitUseSavedToken => self.git_use_saved_token(),
            ModalClick::GitValidateToken => self.git_validate_and_load(),
            ModalClick::GitRepoRow(filtered_idx) => {
                let mut connect = false;
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.field = 1;
                    let filtered = st.filtered_repos();
                    if let Some((orig, _)) = filtered.get(filtered_idx) {
                        if st.repo_selected == *orig {
                            connect = true;
                        } else {
                            st.repo_selected = *orig;
                        }
                    }
                }
                if connect {
                    self.git_connect_selected();
                }
            }
            ModalClick::GitRepoConnect => self.git_connect_selected(),
            ModalClick::GitRepoCreate => self.git_create_repo(),
            ModalClick::GitWizardBack => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    match st.step {
                        GitStep::Repos => {
                            st.step = GitStep::Token;
                            st.field = 3;
                        }
                        GitStep::Token => {
                            st.step = GitStep::Main;
                            st.field = 2;
                        }
                        GitStep::Main => {}
                    }
                    st.error = None;
                }
            }
            ModalClick::SettingsRow(i) => {
                if let Some(Modal::Settings { selected }) = &mut self.modal {
                    *selected = i;
                }
                self.apply_settings_action(i, 1);
            }
            ModalClick::FilePickerJumpSsh => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    let ssh = crate::config::home_dir().join(".ssh");
                    if ssh.is_dir() {
                        fp.set_dir(ssh);
                    } else {
                        self.notify("~/.ssh directory does not exist yet", false);
                    }
                }
            }
            ModalClick::FilePickerJumpHome => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    fp.set_dir(crate::config::home_dir());
                }
            }
            ModalClick::FilePickerUp => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    fp.go_parent();
                }
            }
            ModalClick::FilePickerToggleHidden => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    fp.show_hidden = !fp.show_hidden;
                    fp.refresh();
                }
            }
            ModalClick::FilePickerFilter => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    fp.filtering = !fp.filtering;
                }
            }
            ModalClick::FilePickerRow(row_idx) => {
                if let Some(Modal::FilePicker(fp)) = &mut self.modal {
                    fp.selected = row_idx;
                }
                if m.double {
                    self.activate_file_picker_row();
                }
            }
            ModalClick::FilePickerSelect => {
                self.activate_file_picker_row();
            }
        }
    }

    fn toggle_hosts_panel(&mut self) {
        self.cfg.show_hosts_panel = !self.cfg.show_hosts_panel;
        if self.cfg.show_hosts_panel {
            self.focus = Focus::Hosts;
        } else if self.focus == Focus::Hosts {
            self.focus = Focus::Terminal;
        }
        let _ = self.cfg.save();
    }

    fn toggle_sftp_panel(&mut self) {
        self.cfg.show_sftp_panel = !self.cfg.show_sftp_panel;
        if self.cfg.show_sftp_panel {
            if let Some(t) = self.tabs.get(self.active_tab) {
                t.ensure_sftp();
            }
            self.focus = Focus::SftpRemote;
        } else if self.focus == Focus::SftpRemote {
            self.focus = Focus::Terminal;
        }
        let _ = self.cfg.save();
    }

    fn open_git_config(&mut self) {
        let provider = GitProvider::from_slug(&self.cfg.git_provider);
        let token_id = git_token_secret_id(provider);
        let saved_token_available =
            self.vault.is_unlocked() && self.vault.secrets.iter().any(|s| s.id == token_id);
        self.modal = Some(Modal::GitConfig(GitConfigState {
            remote: self.cfg.git_remote.clone(),
            auto_sync: self.cfg.auto_sync,
            status_line: self.git_state.badge(),
            step: GitStep::Main,
            provider,
            token: String::new(),
            saved_token_available,
            existing_auth_hint: detect_existing_git_auth(),
            account: String::new(),
            repos: Vec::new(),
            repo_selected: 0,
            repo_filter: String::new(),
            repo_scroll: 0,
            new_name: String::new(),
            field: 0,
            busy: None,
            error: None,
        }));
    }

    fn save_git_config(&mut self, sync_now: bool) {
        let Some(Modal::GitConfig(st)) = self.modal.take() else {
            return;
        };
        let trimmed = st.remote.trim().to_string();
        let url_changed = trimmed != self.cfg.git_remote.trim();
        self.cfg.git_remote = trimmed.clone();
        self.cfg.auto_sync = st.auto_sync;
        if url_changed {
            // A manually entered URL means the machine's existing git auth.
            self.cfg.git_provider = String::new();
        }
        let apply_remote = url_changed || self.cfg.git_provider.is_empty();
        let _ = self.cfg.save();
        if !trimmed.is_empty() {
            let repo = self.cfg.repo_dir.clone();
            let url = trimmed.clone();
            let tx = self.git_tx.clone();
            let waker = self.waker.clone();
            self.rt.spawn(async move {
                if sync_now {
                    let outcome = if apply_remote {
                        match git::connect_remote(&repo, &url, "n7ssh: sync inventory & vault").await {
                            Ok(ConnectOutcome::Cloned) => {
                                Ok(SyncOutcome::Synced("Cloned & synced remote inventory".into()))
                            }
                            Ok(ConnectOutcome::Synced(o)) => Ok(o),
                            Err(e) => Err(e),
                        }
                    } else {
                        git::sync(&repo, "n7ssh: sync inventory & vault").await
                    };
                    let _ = tx.send(GitMsg::SyncDone(outcome));
                } else if apply_remote {
                    let _ = git::set_remote(&repo, &url).await;
                }
                let st = git::status(&repo).await;
                let _ = tx.send(GitMsg::Status(st));
                waker();
            });
            if sync_now {
                self.git_state = GitState::Syncing;
                self.notify("Git config saved; syncing...", false);
            } else {
                self.notify("Git configuration saved", false);
            }
        } else if sync_now {
            self.notify("Saved (enter a Remote URL to sync)", true);
        } else {
            self.notify("Git configuration saved", false);
        }
    }

    /// Token step: validate the PAT with the provider, then load the repo list.
    fn git_validate_and_load(&mut self) {
        let Some(Modal::GitConfig(st)) = &mut self.modal else {
            return;
        };
        if st.busy.is_some() {
            return;
        }
        let token = st.token.trim().to_string();
        if token.is_empty() {
            st.error = Some("Paste a token first (Ctrl+V)".into());
            return;
        }
        let provider = st.provider;
        st.busy = Some(format!("Validating {} token...", provider.label()));
        st.error = None;
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let result = async {
                let user = gitapi::validate_token(provider, &token).await?;
                let repos = gitapi::list_repos(provider, &token).await?;
                Ok((user, repos))
            }
            .await;
            let _ = tx.send(GitMsg::ReposLoaded { result });
            waker();
        });
    }

    /// Token step: load the previously saved token for this provider from the vault.
    fn git_use_saved_token(&mut self) {
        let provider = {
            let Some(Modal::GitConfig(st)) = &self.modal else {
                return;
            };
            st.provider
        };
        let id = git_token_secret_id(provider);
        match self.vault.load_secret(&id) {
            Ok(payload) => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.token = payload.secret.clone();
                    st.field = 3;
                    st.error = None;
                }
            }
            Err(e) => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.error = Some(format!("Saved token unavailable: {e}"));
                }
            }
        }
    }

    /// Repos step: connect to the currently selected repository.
    fn git_connect_selected(&mut self) {
        let repo = {
            let Some(Modal::GitConfig(st)) = &mut self.modal else {
                return;
            };
            if st.busy.is_some() {
                return;
            }
            let filtered = st.filtered_repos();
            match filtered.iter().find(|(i, _)| *i == st.repo_selected) {
                Some((_, r)) => (*r).clone(),
                None => {
                    st.error = Some("No repository selected".into());
                    return;
                }
            }
        };
        self.git_connect_repo(repo);
    }

    /// Clones (fresh machine) or links + syncs (existing local vault) the repo.
    fn git_connect_repo(&mut self, repo: RemoteRepo) {
        let Some(Modal::GitConfig(st)) = &mut self.modal else {
            return;
        };
        if st.busy.is_some() {
            return;
        }
        let provider = st.provider;
        let token = st.token.trim().to_string();
        if token.is_empty() {
            st.error = Some("Missing token - go back and validate it first".into());
            return;
        }
        st.busy = Some(format!("Connecting to {}...", repo.full_name));
        st.error = None;
        let repo_dir = self.cfg.repo_dir.clone();
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let result = connect_repo_task(&repo_dir, provider, &token, &repo).await;
            let _ = tx.send(GitMsg::Connected { result });
            waker();
        });
    }

    /// Repos step: create a new always-private n7ssh repo, then connect to it.
    fn git_create_repo(&mut self) {
        let Some(Modal::GitConfig(st)) = &mut self.modal else {
            return;
        };
        if st.busy.is_some() {
            return;
        }
        let name = sanitize_repo_name(&st.new_name);
        if name.is_empty() || name.chars().all(|c| c == '-') {
            st.error = Some("Enter a name for the new repository".into());
            return;
        }
        let token = st.token.trim().to_string();
        if token.is_empty() {
            st.error = Some("Missing token - go back and validate it first".into());
            return;
        }
        let provider = st.provider;
        st.busy = Some(format!("Creating private repo {name}..."));
        st.error = None;
        let tx = self.git_tx.clone();
        let waker = self.waker.clone();
        self.rt.spawn(async move {
            let result = gitapi::create_private_repo(provider, &token, &name).await;
            let _ = tx.send(GitMsg::RepoCreated { result });
            waker();
        });
    }

    fn handle_connected(&mut self, result: Result<ConnectReport>) {
        match result {
            Ok(rep) => {
                self.cfg.git_remote = rep.clean_url.clone();
                self.cfg.git_provider = rep.provider.slug().to_string();
                self.cfg.auto_sync = true;
                let _ = self.cfg.save();
                let mut notes = vec![rep.message.clone()];
                let mut saved_pat = false;
                if self.vault.is_unlocked() {
                    let payload = SecretPayload {
                        kind: SecretKind::Password,
                        label: format!("{} PAT (git sync)", rep.provider.label()),
                        secret: rep.token.clone(),
                        passphrase: None,
                    };
                    saved_pat = self.vault.save_secret(&git_token_secret_id(rep.provider), &payload).is_ok();
                } else {
                    notes.push("vault locked: token kept only in .git/config".into());
                }
                let _ = self.vault.reload();
                self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                if saved_pat && rep.conflicts.is_empty() {
                    self.trigger_git_sync("vault: save encrypted git token");
                } else {
                    self.refresh_git_status();
                }
                if !rep.conflicts.is_empty() {
                    let files = rep.conflicts.clone();
                    let first = files.first().cloned().unwrap_or_default();
                    self.git_state = GitState::Conflict(files.clone());
                    self.modal = Some(Modal::GitConflict {
                        files,
                        selected: 0,
                        diff: "Loading diff...".into(),
                    });
                    self.load_conflict_diff(first);
                    return;
                }
                self.modal = None;
                let warn = rep.marker_missing || rep.public_repo;
                if rep.marker_missing {
                    notes.push("no n7ssh marker found in remote".into());
                }
                if rep.public_repo {
                    notes.push("WARNING: repository is PUBLIC".into());
                }
                self.notify(notes.join(" | "), warn);
            }
            Err(e) => {
                if let Some(Modal::GitConfig(st)) = &mut self.modal {
                    st.busy = None;
                    st.error = Some(e.to_string());
                } else {
                    self.notify(format!("Connect failed: {e}"), true);
                }
            }
        }
    }

    fn cancel_sftp_transfer(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let cleared = tab
            .sftp
            .pending_uploads
            .iter()
            .filter(|o| matches!(o, PendingUploadOp::Upload { .. }))
            .count();
        tab.sftp.pending_uploads.clear();
        if let Some(cancel) = &tab.sftp.active_cancel {
            cancel.store(true, Ordering::Relaxed);
            if cleared > 0 {
                self.notify(format!("Cancelling transfer & {cleared} queued file(s)..."), false);
            } else {
                self.notify("Cancelling SFTP transfer...", false);
            }
        } else if cleared > 0 {
            self.notify(format!("Cleared {cleared} queued upload(s)"), false);
        }
    }

    fn action_git_sync(&mut self) {
        if let GitState::Conflict(files) = &self.git_state {
            let list = files.clone();
            let first = list.first().cloned().unwrap_or_default();
            self.modal = Some(Modal::GitConflict {
                files: list,
                selected: 0,
                diff: "Loading diff...".into(),
            });
            self.load_conflict_diff(first);
        } else if self.cfg.git_remote.is_empty() {
            self.open_git_config();
            self.notify("Configure a Git Remote URL first (F4)", false);
        } else {
            self.trigger_git_sync("n7ssh: sync inventory & vault");
        }
    }

    fn action_toggle_vault_lock(&mut self) {
        if self.vault.is_unlocked() {
            self.vault.lock();
            self.notify("Vault locked (master key zeroized)", false);
        } else {
            self.open_vault_modal(None);
        }
    }

    /// Opens the right vault modal for the current vault state: TOTP
    /// enrollment when no vault exists, TOTP unlock for TOTP vaults, and the
    /// legacy passphrase prompt only for old passphrase vaults.
    fn open_vault_modal(&mut self, pending_host_id: Option<String>) {
        match self.vault.vault_mode() {
            VaultMode::None => {
                let secret = totp::generate_secret();
                let uri = totp::otpauth_uri(&secret);
                let qr = totp::qr_matrix(&uri).unwrap_or_default();
                self.modal = Some(Modal::VaultTotpSetup {
                    secret,
                    uri,
                    qr,
                    code: String::new(),
                    error: None,
                    pending_host_id,
                });
            }
            VaultMode::Totp => {
                let (need_secret, error) = match self.vault.local_totp_matches_vault() {
                    Some(true) => (false, None),
                    Some(false) => (
                        true,
                        Some("Stored TOTP secret does not match this synced vault — enter the vault's Base32 secret".into()),
                    ),
                    None => (true, None),
                };
                self.modal = Some(Modal::VaultTotpUnlock {
                    code: String::new(),
                    secret_input: String::new(),
                    need_secret,
                    focus_secret: need_secret,
                    error,
                    pending_host_id,
                });
            }
            VaultMode::LegacyPassphrase => {
                self.modal = Some(Modal::VaultUnlock {
                    creating: false,
                    pass: String::new(),
                    confirm: String::new(),
                    focus_confirm: false,
                    error: None,
                    pending_host_id,
                });
            }
        }
    }

    fn handle_key(&mut self, k: KeyEv) {
        if k.ctrl('q') {
            self.quit();
            return;
        }

        if self.modal.is_some() {
            self.handle_modal_key(k);
            return;
        }

        match k.key {
            Key::F(1) => {
                self.modal = Some(Modal::Help);
                return;
            }
            Key::F(2) => {
                self.toggle_hosts_panel();
                return;
            }
            Key::F(3) => {
                self.toggle_sftp_panel();
                return;
            }
            Key::F(4) => {
                self.open_git_config();
                return;
            }
            Key::F(5) => {
                self.action_git_sync();
                return;
            }
            Key::F(6) => {
                self.modal = Some(Modal::Settings { selected: 0 });
                return;
            }
            Key::F(10) => {
                self.action_toggle_vault_lock();
                return;
            }
            Key::Left if k.mods.alt => {
                self.cycle_focus(-1);
                return;
            }
            Key::Right if k.mods.alt => {
                self.cycle_focus(1);
                return;
            }
            Key::Char(c @ '1'..='9') if k.mods.alt => {
                let idx = (c as usize) - ('1' as usize);
                if idx < self.tabs.len() {
                    self.active_tab = idx;
                    self.focus = Focus::Terminal;
                }
                return;
            }
            Key::Char('w') | Key::Char('W') if k.mods.alt => {
                self.close_active_tab();
                return;
            }
            _ => {}
        }

        match self.focus {
            Focus::Hosts => self.handle_hosts_key(k),
            Focus::Terminal => self.handle_terminal_key(k),
            Focus::SftpRemote => self.handle_sftp_remote_key(k),
        }
    }

    fn cycle_focus(&mut self, dir: i32) {
        let mut order = Vec::new();
        if self.cfg.show_hosts_panel {
            order.push(Focus::Hosts);
        }
        order.push(Focus::Terminal);
        if self.cfg.show_sftp_panel {
            order.push(Focus::SftpRemote);
        }
        if order.is_empty() {
            return;
        }
        let pos = order.iter().position(|f| *f == self.focus).unwrap_or(0) as i32;
        let next = (pos + dir).rem_euclid(order.len() as i32) as usize;
        self.focus = order[next];
    }

    fn close_tab_at(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        let tab = self.tabs.remove(idx);
        tab.close();
        if self.active_tab >= self.tabs.len() && !self.tabs.is_empty() {
            self.active_tab = self.tabs.len() - 1;
        }
        if self.tabs.is_empty() {
            self.focus = Focus::Hosts;
        }
    }

    fn close_active_tab(&mut self) {
        let idx = self.active_tab;
        self.close_tab_at(idx);
    }

    fn move_host_selection(&mut self, delta: i32) {
        let len = self.cached_host_rows.len();
        if len == 0 {
            return;
        }
        let mut idx = self.host_selected as i32;
        let step = if delta >= 0 { 1 } else { -1 };
        for _ in 0..len {
            idx = (idx + step).clamp(0, len as i32 - 1);
            if matches!(self.cached_host_rows[idx as usize], HostRow::Host(_)) {
                self.host_selected = idx as usize;
                return;
            }
            if (step < 0 && idx == 0) || (step > 0 && idx == len as i32 - 1) {
                break;
            }
        }
    }

    fn delete_selected_host(&mut self) {
        if let Some(h) = self.selected_host().cloned() {
            if let Err(e) = self.vault.delete_host(&h.id) {
                self.notify(format!("Delete failed: {e}"), true);
            } else {
                self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                self.select_first_host();
                self.notify(format!("Deleted host {}", h.name), false);
                self.after_vault_write(&format!("host: remove {}", h.id));
            }
        }
    }

    fn handle_hosts_key(&mut self, k: KeyEv) {
        if self.filtering_hosts {
            if k.is_modal_paste() {
                self.paste_from_clipboard();
                return;
            }
            match k.key {
                Key::Esc => {
                    self.filtering_hosts = false;
                    self.host_filter.clear();
                    self.cached_host_rows = build_host_rows(&self.vault.hosts, "");
                    self.select_first_host();
                }
                Key::Enter => {
                    self.filtering_hosts = false;
                }
                Key::Backspace => {
                    self.host_filter.pop();
                    self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                    self.select_first_host();
                }
                _ => {
                    if let Some(c) = k.text() {
                        self.host_filter.push(c);
                        self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                        self.select_first_host();
                    }
                }
            }
            return;
        }

        match k.key {
            Key::Up => self.move_host_selection(-1),
            Key::Down => self.move_host_selection(1),
            Key::Char('/') => {
                self.filtering_hosts = true;
            }
            Key::Enter => {
                if let Some(id) = self.selected_host().map(|h| h.id.clone()) {
                    self.connect_host(&id);
                }
            }
            Key::Char('a') => {
                self.modal = Some(Modal::HostEditor(HostForm::new_empty()));
            }
            Key::Char('e') => {
                if let Some(h) = self.selected_host().cloned() {
                    self.modal = Some(Modal::HostEditor(HostForm::from_host(&h)));
                }
            }
            Key::Char('d') => self.delete_selected_host(),
            Key::Char('k') => {
                self.modal = Some(Modal::SecretManager { selected: 0, creating: None });
            }
            Key::Char('i') => {
                self.import_ssh_config();
            }
            Key::Tab => self.cycle_focus(1),
            _ => {}
        }
    }

    fn import_ssh_config(&mut self) {
        let p = crate::config::home_dir().join(".ssh").join("config");
        match self.vault.store.import_ssh_config(&p) {
            Ok(n) => {
                let _ = self.vault.reload();
                self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                self.select_first_host();
                self.notify(format!("Imported {n} host(s) from ~/.ssh/config"), false);
                if n > 0 {
                    self.after_vault_write(&format!("host: import {n} from ssh config"));
                }
            }
            Err(e) => self.notify(format!("Import failed: {e}"), true),
        }
    }

    fn after_vault_write(&mut self, msg: &str) {
        if self.cfg.auto_sync && !self.cfg.git_remote.trim().is_empty() {
            self.trigger_git_sync(msg);
        } else {
            self.refresh_git_status();
        }
    }

    fn handle_terminal_key(&mut self, k: KeyEv) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            match k.key {
                Key::Char('a') => self.modal = Some(Modal::HostEditor(HostForm::new_empty())),
                Key::Char('k') => self.modal = Some(Modal::SecretManager { selected: 0, creating: None }),
                Key::Char('i') => self.import_ssh_config(),
                Key::Enter => {
                    if let Some(id) = self.selected_host().map(|h| h.id.clone()) {
                        self.connect_host(&id);
                    }
                }
                Key::Tab => self.cycle_focus(1),
                _ => {}
            }
            return;
        };

        // Terminal copy/paste (Ctrl+Shift+C / Ctrl+Shift+V / Ctrl+Ins / Shift+Ins)
        if k.is_term_copy() {
            let sel = tab.screen.selected_text();
            if let Some(text) = sel {
                self.copy_to_clipboard(&text);
            } else {
                self.notify("Drag or double-click in terminal to select text first", false);
            }
            return;
        }
        if k.is_term_paste() {
            self.paste_from_clipboard();
            return;
        }

        // Shift+PageUp/PageDown scrolls terminal scrollback
        if k.mods.shift && k.key == Key::PageUp {
            tab.screen.scroll_lines(-10);
            return;
        }
        if k.mods.shift && k.key == Key::PageDown {
            tab.screen.scroll_lines(10);
            return;
        }

        // Reconnect disconnected/errored tab on Enter
        if matches!(tab.status, SessionStatus::Disconnected | SessionStatus::Error) && k.key == Key::Enter {
            let host_id = tab.host_id.clone();
            self.close_active_tab();
            self.connect_host(&host_id);
            return;
        }

        tab.screen.clear_selection();
        if let Some(bytes) = encode_key(&k, tab.screen.app_cursor()) {
            tab.send_bytes(bytes);
        }
    }

    fn sftp_remote_activate(&mut self) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else { return };
        if tab.sftp.tx.is_none() {
            return;
        }
        if tab.sftp.remote_selected == 0 {
            let parent = parent_remote(&tab.sftp.remote_dir);
            tab.sftp.send(SftpCmd::List(parent));
            return;
        }
        let chosen = tab
            .sftp
            .visible_remote()
            .get(tab.sftp.remote_selected - 1)
            .cloned()
            .cloned();
        if let Some(entry) = chosen {
            if entry.is_dir {
                tab.sftp.send(SftpCmd::List(entry.path));
            } else {
                tab.sftp.send(SftpCmd::ReadText { remote: entry.path });
            }
        }
    }

    fn action_sftp_go_path(&mut self) {
        let cur = self
            .tabs
            .get(self.active_tab)
            .map(|t| t.sftp.remote_dir.clone())
            .unwrap_or_else(|| "/".into());
        self.modal = Some(Modal::SftpPrompt {
            kind: SftpPromptKind::GoPath,
            input: cur,
            browse_focused: false,
        });
    }

    fn action_sftp_upload_prompt(&mut self) {
        let base = self.cfg.download_dir.to_string_lossy().to_string();
        self.modal = Some(Modal::SftpPrompt {
            kind: SftpPromptKind::UploadPath,
            input: format!("{base}/"),
            browse_focused: false,
        });
    }

    fn action_sftp_download(&mut self) {
        if let Some(entry) = self.selected_remote_entry() {
            if entry.is_dir {
                self.notify("Select a file to download", true);
            } else {
                let dest = self.cfg.download_dir.join(&entry.name).to_string_lossy().to_string();
                self.modal = Some(Modal::SftpPrompt {
                    kind: SftpPromptKind::DownloadPath { remote_path: entry.path },
                    input: dest,
                    browse_focused: false,
                });
            }
        }
    }

    fn action_sftp_edit(&mut self) {
        if let Some(entry) = self.selected_remote_entry()
            && !entry.is_dir
            && let Some(tab) = self.tabs.get(self.active_tab)
        {
            tab.sftp.send(SftpCmd::ReadText { remote: entry.path });
        }
    }

    fn action_sftp_rename(&mut self) {
        if let Some(entry) = self.selected_remote_entry() {
            self.modal = Some(Modal::SftpPrompt {
                kind: SftpPromptKind::Rename { old_path: entry.path },
                input: entry.name,
                browse_focused: false,
            });
        }
    }

    fn action_sftp_chmod(&mut self) {
        if let Some(entry) = self.selected_remote_entry() {
            self.modal = Some(Modal::SftpPrompt {
                kind: SftpPromptKind::Chmod { path: entry.path },
                input: format!("{:o}", entry.permissions & 0o7777),
                browse_focused: false,
            });
        }
    }

    fn action_sftp_delete(&mut self) {
        if let Some(entry) = self.selected_remote_entry() {
            self.modal = Some(Modal::SftpPrompt {
                kind: SftpPromptKind::DeleteConfirm { path: entry.path, is_dir: entry.is_dir },
                input: String::new(),
                browse_focused: false,
            });
        }
    }

    fn handle_sftp_remote_key(&mut self, k: KeyEv) {
        if self.tabs.get(self.active_tab).is_none() {
            if k.key == Key::Tab {
                self.cycle_focus(1);
            }
            return;
        }
        match k.key {
            Key::Up => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.sftp.remote_selected = tab.sftp.remote_selected.saturating_sub(1);
                }
            }
            Key::Down => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max = tab.sftp.visible_remote().len();
                    tab.sftp.remote_selected = (tab.sftp.remote_selected + 1).min(max);
                }
            }
            Key::Backspace => {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    tab.sftp.send(SftpCmd::List(parent_remote(&tab.sftp.remote_dir)));
                }
            }
            Key::Enter => self.sftp_remote_activate(),
            Key::Esc => self.cancel_sftp_transfer(),
            Key::Char('.') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.sftp.show_hidden = !tab.sftp.show_hidden;
                    tab.sftp.remote_selected = 0;
                }
            }
            Key::Char('s') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.sftp.follow_cwd = !tab.sftp.follow_cwd;
                }
            }
            Key::Char('g') => self.action_sftp_go_path(),
            Key::Char('n') => {
                self.modal = Some(Modal::SftpPrompt {
                    kind: SftpPromptKind::Mkdir,
                    input: String::new(),
                    browse_focused: false,
                });
            }
            Key::Char('u') => self.action_sftp_upload_prompt(),
            Key::Char('d') => self.action_sftp_download(),
            Key::Char('e') => self.action_sftp_edit(),
            Key::Char('r') => self.action_sftp_rename(),
            Key::Char('m') => self.action_sftp_chmod(),
            Key::Char('x') | Key::Delete => self.action_sftp_delete(),
            Key::Tab => self.cycle_focus(1),
            _ => {}
        }
    }

    fn selected_remote_entry(&self) -> Option<crate::ssh::sftp::RemoteEntry> {
        let tab = self.tabs.get(self.active_tab)?;
        if tab.sftp.remote_selected == 0 {
            return None;
        }
        tab.sftp
            .visible_remote()
            .get(tab.sftp.remote_selected - 1)
            .cloned()
            .cloned()
    }

    fn start_upload(&mut self, local: PathBuf, remote: String) {
        let id = self.next_transfer_id;
        self.next_transfer_id += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.sftp.active_cancel = Some(cancel.clone());
            tab.sftp.send(SftpCmd::Upload { id, local, remote, cancel });
        }
    }

    fn start_download(&mut self, remote: String, local: PathBuf) {
        let id = self.next_transfer_id;
        self.next_transfer_id += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.sftp.active_cancel = Some(cancel.clone());
            tab.sftp.send(SftpCmd::Download { id, remote, local, cancel });
        }
    }

    fn save_host_editor(&mut self) {
        let Some(Modal::HostEditor(form)) = self.modal.take() else { return };
        self.save_host_form(form);
    }

    fn save_host_form(&mut self, mut form: HostForm) {
        if matches!(form.auth_idx, 4 | 5) {
            let mut host = match form.to_host_with_auth(AuthMethod::Prompt) {
                Ok(h) => h,
                Err(e) => {
                    form.error = Some(e);
                    self.modal = Some(Modal::HostEditor(form));
                    return;
                }
            };
            let raw_val = form.auth_value.trim();
            if raw_val.is_empty() {
                form.error = Some(if form.auth_idx == 4 {
                    "Password is required".into()
                } else {
                    "Private key path or PEM is required".into()
                });
                self.modal = Some(Modal::HostEditor(form));
                return;
            }
            let (kind, secret_body) = if form.auth_idx == 4 {
                (SecretKind::Password, form.auth_value.clone())
            } else {
                let p = expand_tilde(raw_val);
                let body = if !form.auth_value.contains('\n') && p.is_file() {
                    match std::fs::read_to_string(&p) {
                        Ok(s) => s,
                        Err(e) => {
                            form.error = Some(format!("Failed to read key file: {e}"));
                            self.modal = Some(Modal::HostEditor(form));
                            return;
                        }
                    }
                } else if form.auth_value.contains('\n') {
                    form.auth_value.clone()
                } else {
                    form.error = Some(format!("Key file not found: {}", p.display()));
                    self.modal = Some(Modal::HostEditor(form));
                    return;
                };
                (SecretKind::PrivateKey, body)
            };

            if !self.vault.is_unlocked() {
                self.pending_host_save = Some(form);
                self.open_vault_modal(None);
                self.notify("Unlock vault to encrypt & sync host credentials", false);
                return;
            }

            if host.id.is_empty() {
                host.id = slugify(if host.name.is_empty() { &host.host } else { &host.name });
            }
            let suffix = if kind == SecretKind::Password { "pass" } else { "key" };
            let secret_id = format!("{}-{suffix}", host.id);
            let payload = SecretPayload {
                kind,
                label: format!("{} ({})", host.name, host.user),
                secret: secret_body,
                passphrase: (kind == SecretKind::PrivateKey && !form.key_passphrase.is_empty())
                    .then(|| form.key_passphrase.clone()),
            };
            let clean_id = match self.vault.save_secret(&secret_id, &payload) {
                Ok(id) => id,
                Err(e) => {
                    form.error = Some(e.to_string());
                    self.modal = Some(Modal::HostEditor(form));
                    return;
                }
            };
            host.auth = AuthMethod::Secret { secret_id: clean_id.clone() };
            if let Err(e) = self.vault.save_host(&mut host) {
                form.error = Some(e.to_string());
                self.modal = Some(Modal::HostEditor(form));
                return;
            }
            self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
            self.notify(format!("Saved host {} (secret '{clean_id}' encrypted)", host.name), false);
            self.after_vault_write(&format!("host: save {} + encrypted secret", host.id));
            return;
        }

        match form.to_host() {
            Ok(mut h) => {
                if let Err(e) = self.vault.save_host(&mut h) {
                    form.error = Some(e.to_string());
                    self.modal = Some(Modal::HostEditor(form));
                } else {
                    self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
                    self.notify(format!("Saved host {}", h.name), false);
                    self.after_vault_write(&format!("host: save {}", h.id));
                }
            }
            Err(e) => {
                form.error = Some(e);
                self.modal = Some(Modal::HostEditor(form));
            }
        }
    }

    fn finish_pending_host_save(&mut self) {
        if let Some(form) = self.pending_host_save.take() {
            self.save_host_form(form);
        }
    }

    fn sync_local_keys_to_vault(&mut self) {
        if !self.vault.is_unlocked() {
            self.notify("Unlock the vault first ([u])", true);
            return;
        }
        let hosts = self.vault.hosts.clone();
        let mut migrated = 0usize;
        let mut missing = 0usize;
        for mut h in hosts {
            let AuthMethod::KeyFile { path } = &h.auth else {
                continue;
            };
            let expanded = expand_tilde(path.trim());
            let Ok(body) = std::fs::read_to_string(&expanded) else {
                missing += 1;
                continue;
            };
            let secret_id = format!("{}-key", h.id);
            let payload = SecretPayload {
                kind: SecretKind::PrivateKey,
                label: format!("{} ({})", h.name, h.user),
                secret: body,
                passphrase: None,
            };
            if let Ok(clean_id) = self.vault.save_secret(&secret_id, &payload) {
                h.auth = AuthMethod::Secret { secret_id: clean_id };
                if self.vault.save_host(&mut h).is_ok() {
                    migrated += 1;
                }
            }
        }
        if migrated > 0 {
            self.cached_host_rows = build_host_rows(&self.vault.hosts, &self.host_filter);
            let msg = if missing > 0 {
                format!("Encrypted {migrated} key(s) into vault ({missing} local file(s) missing)")
            } else {
                format!("Encrypted {migrated} local key(s) into synced vault")
            };
            self.notify(msg, missing > 0);
            self.after_vault_write(&format!("secret: migrate {migrated} ssh key(s)"));
        } else if missing > 0 {
            self.notify(format!("{missing} local key file(s) not found on this PC"), true);
        } else {
            self.notify("All host keys are already stored in the vault", false);
        }
    }

    fn open_totp_backup_modal(&mut self) {
        if !self.vault.is_unlocked() {
            self.notify("Unlock the vault first ([u])", true);
            return;
        }
        if self.vault.vault_mode() != VaultMode::Totp {
            self.notify("Only TOTP vaults have a TOTP backup secret", false);
            return;
        }
        let Some(secret) = self.vault.local_totp_secret() else {
            self.notify("No local TOTP secret found on this machine", true);
            return;
        };
        let uri = totp::otpauth_uri(&secret);
        let qr = totp::qr_matrix(&uri).unwrap_or_default();
        let synced = self.vault.has_synced_totp_secret();
        self.modal = Some(Modal::VaultTotpBackup { secret, uri, qr, synced });
    }

    fn save_secret_form(&mut self) {
        let Some(Modal::SecretManager { selected, creating: Some(mut sf) }) = self.modal.take() else {
            return;
        };
        if sf.id.trim().is_empty() || sf.value.trim().is_empty() {
            sf.error = Some("Secret ID and value are required".into());
            self.modal = Some(Modal::SecretManager { selected, creating: Some(sf) });
            return;
        }
        let secret_body = match sf.kind {
            SecretKind::Password => Ok(sf.value.clone()),
            SecretKind::PrivateKey => {
                let p = expand_tilde(sf.value.trim());
                if !sf.value.contains('\n') && p.is_file() {
                    std::fs::read_to_string(&p).map_err(|e| e.to_string())
                } else {
                    Ok(sf.value.clone())
                }
            }
        };
        match secret_body {
            Ok(body) => {
                let payload = SecretPayload {
                    kind: sf.kind,
                    label: if sf.label.trim().is_empty() { sf.id.clone() } else { sf.label.clone() },
                    secret: body,
                    passphrase: (!sf.passphrase.is_empty()).then(|| sf.passphrase.clone()),
                };
                match self.vault.save_secret(&sf.id, &payload) {
                    Ok(clean_id) => {
                        self.modal = Some(Modal::SecretManager { selected, creating: None });
                        self.notify(format!("Encrypted secret '{clean_id}' saved"), false);
                        self.after_vault_write(&format!("secret: update {clean_id}"));
                    }
                    Err(e) => {
                        sf.error = Some(e.to_string());
                        self.modal = Some(Modal::SecretManager { selected, creating: Some(sf) });
                    }
                }
            }
            Err(e) => {
                sf.error = Some(e);
                self.modal = Some(Modal::SecretManager { selected, creating: Some(sf) });
            }
        }
    }

    fn apply_settings_action(&mut self, row: usize, dir: i32) {
        let mut close_after = false;
        match row {
            0 => {
                let extra = self.vault.store.themes_dir();
                let all = theme::all(Some(&extra));
                let pos = all
                    .iter()
                    .position(|t| t.name.eq_ignore_ascii_case(&self.cfg.theme))
                    .unwrap_or(0) as i32;
                let next = (pos + dir).rem_euclid(all.len() as i32) as usize;
                self.cfg.theme = all[next].name.clone();
                self.theme = Theme::load(&self.cfg.theme, Some(&extra));
                self.dirty_config = true;
            }
            1 => {
                let pos = font::SIZES
                    .iter()
                    .position(|s| *s == self.cfg.font_size)
                    .unwrap_or(1) as i32;
                let next = (pos + dir).rem_euclid(font::SIZES.len() as i32) as usize;
                self.cfg.font_size = font::SIZES[next];
                self.dirty_config = true;
            }
            2 => {
                self.cfg.crt_effect = !self.cfg.crt_effect;
                self.dirty_config = true;
            }
            3 => {
                self.cfg.glow = !self.cfg.glow;
                self.dirty_config = true;
            }
            4 => {
                self.cfg.scanlines = !self.cfg.scanlines;
                self.dirty_config = true;
            }
            5 => {
                self.cfg.vignette = !self.cfg.vignette;
                self.dirty_config = true;
            }
            6 => {
                self.cfg.tint_terminal_ansi = !self.cfg.tint_terminal_ansi;
            }
            7 => {
                self.import_ssh_config();
                close_after = true;
            }
            _ => {}
        }
        let _ = self.cfg.save();
        if close_after {
            self.modal = None;
        }
    }

    fn copy_active_modal_field(&mut self) {
        let to_copy = match &self.modal {
            Some(Modal::HostEditor(form)) if !form.active_is_masked() => {
                form.active_buf().map(str::to_string)
            }
            Some(Modal::SecretManager { creating: Some(sf), .. }) if !sf.active_is_masked() => {
                sf.active_buf().map(str::to_string)
            }
            Some(Modal::SftpPrompt { kind, input, .. }) if !matches!(kind, SftpPromptKind::DeleteConfirm { .. }) => {
                Some(input.clone())
            }
            Some(Modal::GitConfig(st)) if st.step == GitStep::Main && st.field == 0 => {
                Some(st.remote.clone())
            }
            Some(Modal::VaultTotpSetup { secret, .. })
            | Some(Modal::VaultTotpBackup { secret, .. }) => Some(secret.clone()),
            Some(Modal::QuickEditor { lines, .. }) => Some(lines.join("\n")),
            Some(Modal::AuthInput { challenge, input }) if !challenge.prompt.masked => Some(input.clone()),
            _ => None,
        };
        if let Some(s) = to_copy
            && !s.is_empty()
        {
            self.copy_to_clipboard(&s);
        }
    }

    fn handle_modal_key(&mut self, k: KeyEv) {
        // Universal copy/paste inside any modal text input
        if k.is_modal_paste() {
            self.paste_from_clipboard();
            return;
        }
        if k.is_modal_copy() {
            self.copy_active_modal_field();
            return;
        }
        if k.ctrl('u') {
            let uri_to_copy = match &self.modal {
                Some(Modal::VaultTotpSetup { uri, .. })
                | Some(Modal::VaultTotpBackup { uri, .. }) => Some(uri.clone()),
                _ => None,
            };
            if let Some(u) = uri_to_copy {
                self.copy_to_clipboard(&u);
                return;
            }
        }

        let Some(mut modal) = self.modal.take() else { return };
        let mut keep = true;

        match &mut modal {
            Modal::Help => {
                if matches!(k.key, Key::Esc | Key::F(1) | Key::Enter | Key::Char('q')) {
                    keep = false;
                }
            }

            Modal::VaultUnlock { creating, pass, confirm, focus_confirm, error, pending_host_id } => match k.key {
                Key::Esc => {
                    self.pending_host_save = None;
                    keep = false;
                }
                Key::Tab if *creating => *focus_confirm = !*focus_confirm,
                Key::Backspace => {
                    let target = if *creating && *focus_confirm { confirm } else { pass };
                    target.pop();
                }
                Key::Enter => {
                    if *creating && !*focus_confirm && confirm.is_empty() {
                        *focus_confirm = true;
                    } else if *creating && pass != confirm {
                        *error = Some("Passphrases do not match".into());
                    } else if pass.is_empty() {
                        *error = Some("Passphrase cannot be empty".into());
                    } else {
                        match self.vault.init_or_unlock(pass) {
                            Ok(created) => {
                                let pending = pending_host_id.take();
                                keep = false;
                                self.notify(
                                    if created { "Vault initialized & unlocked" } else { "Vault unlocked" },
                                    false,
                                );
                                if created && self.pending_host_save.is_none() {
                                    self.after_vault_write("vault: initialize header");
                                }
                                self.finish_pending_host_save();
                                if let Some(hid) = pending {
                                    self.connect_host(&hid);
                                }
                            }
                            Err(e) => {
                                *error = Some(e.to_string());
                                pass.clear();
                            }
                        }
                    }
                }
                _ => {
                    if let Some(c) = k.text() {
                        let target = if *creating && *focus_confirm { confirm } else { pass };
                        target.push(c);
                    }
                }
            },

            Modal::VaultTotpSetup { secret, code, error, pending_host_id, .. } => match k.key {
                Key::Esc => {
                    self.pending_host_save = None;
                    keep = false;
                }
                Key::Backspace => {
                    code.pop();
                }
                Key::Enter => {
                    if code.len() != 6 {
                        *error = Some("Enter the 6-digit code from your authenticator".into());
                    } else {
                        match self.vault.init_totp_vault(secret, code, totp::now_secs()) {
                            Ok(()) => {
                                let pending = pending_host_id.take();
                                keep = false;
                                self.notify("TOTP vault initialized & unlocked (k, t, s to sync secret via Git)", false);
                                if self.pending_host_save.is_none() {
                                    self.after_vault_write("vault: initialize TOTP header");
                                }
                                self.finish_pending_host_save();
                                if let Some(hid) = pending {
                                    self.connect_host(&hid);
                                }
                            }
                            Err(e) => {
                                *error = Some(e.to_string());
                                code.clear();
                            }
                        }
                    }
                }
                _ => {
                    if let Some(c) = k.text()
                        && c.is_ascii_digit()
                        && code.len() < 6
                    {
                        code.push(c);
                    }
                }
            },

            Modal::VaultTotpBackup { synced, .. } => match k.key {
                Key::Esc | Key::Enter | Key::Char('q') => {
                    keep = false;
                }
                Key::Char('s') => {
                    self.modal = Some(Modal::TotpSyncPassphrase {
                        pass: String::new(),
                        confirm: String::new(),
                        focus_confirm: false,
                        error: None,
                    });
                }
                Key::Char('x') => match self.vault.remove_synced_totp_secret() {
                    Ok(()) => {
                        *synced = false;
                        self.notify("Synced TOTP secret removed (note: still in Git history!)", false);
                        self.after_vault_write("totp: remove synced secret");
                    }
                    Err(e) => self.notify(format!("Remove synced TOTP secret failed: {e}"), true),
                },
                _ => {}
            },

            Modal::TotpSyncPassphrase { pass, confirm, focus_confirm, error } => match k.key {
                Key::Esc => {
                    keep = false;
                }
                Key::Tab | Key::Up | Key::Down => *focus_confirm = !*focus_confirm,
                Key::Backspace => {
                    let target = if *focus_confirm { confirm } else { pass };
                    target.pop();
                }
                Key::Enter => {
                    if pass.is_empty() {
                        *error = Some("Sync passphrase cannot be empty".into());
                    } else if pass != confirm {
                        *error = Some("Passphrases do not match".into());
                        confirm.clear();
                    } else {
                        match self.vault.sync_totp_secret_encrypted(pass) {
                            Ok(()) => {
                                self.notify("TOTP secret synced encrypted (totp.secret.enc)", false);
                                self.after_vault_write("totp: sync encrypted secret to vault repo");
                                self.open_totp_backup_modal();
                            }
                            Err(e) => {
                                *error = Some(e.to_string());
                            }
                        }
                    }
                }
                _ => {
                    if let Some(c) = k.text()
                        && !c.is_control()
                    {
                        let target = if *focus_confirm { confirm } else { pass };
                        target.push(c);
                    }
                }
            },

            Modal::VaultTotpUnlock { code, secret_input, need_secret, focus_secret, error, pending_host_id } => {
                match k.key {
                    Key::Esc => {
                        self.pending_host_save = None;
                        keep = false;
                    }
                    Key::F(2) if !*need_secret => {
                        *need_secret = true;
                        *focus_secret = true;
                        *error = None;
                    }
                    Key::Tab | Key::Up | Key::Down if *need_secret => *focus_secret = !*focus_secret,
                    Key::Backspace => {
                        if *need_secret && *focus_secret {
                            secret_input.pop();
                        } else {
                            code.pop();
                        }
                    }
                    Key::Enter => {
                        if *need_secret && *focus_secret && code.is_empty() {
                            if secret_input.trim().is_empty() {
                                *error = Some("Enter your Base32 TOTP secret first".into());
                            } else {
                                *focus_secret = false;
                            }
                        } else if code.len() != 6 {
                            *error = Some("Enter the 6-digit code from your authenticator".into());
                        } else {
                            let res = if *need_secret && !secret_input.trim().is_empty() {
                                self.vault.unlock_with_totp(
                                    Some(secret_input.as_str()),
                                    code,
                                    totp::now_secs(),
                                )
                            } else {
                                self.vault.unlock_with_totp(None, code, totp::now_secs())
                            };
                            match res {
                                Ok(()) => {
                                    let pending = pending_host_id.take();
                                    keep = false;
                                    self.notify("Vault unlocked", false);
                                    self.finish_pending_host_save();
                                    if let Some(hid) = pending {
                                        self.connect_host(&hid);
                                    }
                                }
                                Err(e) => {
                                    *error = Some(e.to_string());
                                    code.clear();
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(c) = k.text() {
                            if *need_secret && *focus_secret {
                                if c.is_ascii_alphanumeric() || matches!(c, '=' | ' ' | '-' | ':' | '/' | '?' | '&') {
                                    secret_input.push(c);
                                }
                            } else if c.is_ascii_digit() && code.len() < 6 {
                                code.push(c);
                            }
                        }
                    }
                }
            }

            Modal::HostEditor(form) => {
                let on_field6 = form.field == 6;
                let has_browse = on_field6 && matches!(form.auth_idx, 1 | 2 | 5);
                let on_browse = has_browse && form.browse_focused;
                let key_picker_key = (k.ctrl('o') || k.key == Key::F(2)) && matches!(form.auth_idx, 2 | 5);
                let secret_picker_key = (k.ctrl('o') || k.key == Key::F(2)) && form.auth_idx == 1;
                let secret_field_enter =
                    form.auth_idx == 1 && on_field6 && !form.browse_focused && k.key == Key::Enter;
                let field_count = form.field_count();
                if k.ctrl('s') {
                    self.modal = Some(modal);
                    self.save_host_editor();
                    return;
                } else if key_picker_key
                    || (matches!(form.auth_idx, 2 | 5) && on_browse && matches!(k.key, Key::Enter | Key::Char(' ')))
                {
                    let cur = form.auth_value.clone();
                    if let Modal::HostEditor(mut f) = modal {
                        f.browse_focused = false;
                        self.modal = Some(Modal::FilePicker(FilePickerState::open_for_key(
                            " SELECT SSH PRIVATE KEY ",
                            &cur,
                            FilePickerTarget::HostKeyFile(f),
                        )));
                    }
                    return;
                } else if secret_picker_key
                    || secret_field_enter
                    || (form.auth_idx == 1 && on_browse && matches!(k.key, Key::Enter | Key::Char(' ')))
                {
                    if let Modal::HostEditor(mut f) = modal {
                        f.browse_focused = false;
                        let st = SecretPickerState::open_for_host(f, &self.vault.secrets);
                        self.modal = Some(Modal::SecretPicker(st));
                    }
                    return;
                } else {
                    match k.key {
                        Key::Esc => keep = false,
                        Key::Tab | Key::Down => {
                            if has_browse && !form.browse_focused {
                                form.browse_focused = true;
                            } else {
                                form.browse_focused = false;
                                form.field = (form.field + 1) % field_count;
                            }
                        }
                        Key::BackTab | Key::Up => {
                            if on_browse {
                                form.browse_focused = false;
                            } else if form.field == 7 && matches!(form.auth_idx, 1 | 2 | 5) {
                                form.field = 6;
                                form.browse_focused = true;
                            } else {
                                form.browse_focused = false;
                                form.field = (form.field + field_count - 1) % field_count;
                            }
                        }
                        Key::Right if has_browse && !form.browse_focused => {
                            form.browse_focused = true;
                        }
                        Key::Left if on_browse => {
                            form.browse_focused = false;
                        }
                        Key::Left if form.field == 5 => {
                            form.browse_focused = false;
                            form.auth_idx = (form.auth_idx + 5) % 6;
                            form.field = form.field.min(form.field_count() - 1);
                        }
                        Key::Right | Key::Char(' ') if form.field == 5 => {
                            form.browse_focused = false;
                            form.auth_idx = (form.auth_idx + 1) % 6;
                            form.field = form.field.min(form.field_count() - 1);
                        }
                        Key::Backspace => {
                            form.browse_focused = false;
                            if let Some(b) = form.active_buf_mut() {
                                b.pop();
                            }
                        }
                        Key::Enter => {
                            if form.field + 1 < field_count {
                                form.field += 1;
                                form.browse_focused = false;
                            } else {
                                self.modal = Some(modal);
                                self.save_host_editor();
                                return;
                            }
                        }
                        _ => {
                            if let Some(c) = k.text() {
                                form.browse_focused = false;
                                if let Some(b) = form.active_buf_mut() {
                                    b.push(c);
                                }
                            }
                        }
                    }
                }
            }

            Modal::SecretManager { selected, creating } => {
                if let Some(sf) = creating {
                    let on_browse = sf.kind == SecretKind::PrivateKey && sf.field == 3 && sf.browse_focused;
                    let save_now = k.ctrl('s') || (k.key == Key::Enter && sf.field + 1 == SecretForm::FIELD_COUNT);
                    if save_now {
                        self.modal = Some(modal);
                        self.save_secret_form();
                        return;
                    } else if ((k.ctrl('o') || k.key == Key::F(2)) && sf.kind == SecretKind::PrivateKey)
                        || (on_browse && matches!(k.key, Key::Enter | Key::Char(' ')))
                    {
                        let cur = sf.value.clone();
                        if let Modal::SecretManager { selected: sel, creating: Some(mut form) } = modal {
                            form.browse_focused = false;
                            self.modal = Some(Modal::FilePicker(FilePickerState::open_for_key(
                                " SELECT PRIVATE KEY TO ENCRYPT ",
                                &cur,
                                FilePickerTarget::SecretKeyFile { selected: sel, form },
                            )));
                        }
                        return;
                    } else {
                        match k.key {
                            Key::Esc => *creating = None,
                            Key::Tab | Key::Down => {
                                if sf.kind == SecretKind::PrivateKey && sf.field == 3 && !sf.browse_focused {
                                    sf.browse_focused = true;
                                } else {
                                    sf.browse_focused = false;
                                    sf.field = (sf.field + 1) % SecretForm::FIELD_COUNT;
                                }
                            }
                            Key::Enter => {
                                sf.browse_focused = false;
                                sf.field = (sf.field + 1) % SecretForm::FIELD_COUNT;
                            }
                            Key::BackTab | Key::Up => {
                                if on_browse {
                                    sf.browse_focused = false;
                                } else if sf.kind == SecretKind::PrivateKey && sf.field == 4 {
                                    sf.field = 3;
                                    sf.browse_focused = true;
                                } else {
                                    sf.browse_focused = false;
                                    sf.field = (sf.field + SecretForm::FIELD_COUNT - 1) % SecretForm::FIELD_COUNT;
                                }
                            }
                            Key::Right if sf.kind == SecretKind::PrivateKey && sf.field == 3 && !sf.browse_focused => {
                                sf.browse_focused = true;
                            }
                            Key::Left if on_browse => {
                                sf.browse_focused = false;
                            }
                            Key::Left | Key::Right | Key::Char(' ') if sf.field == 2 => {
                                sf.browse_focused = false;
                                sf.kind = match sf.kind {
                                    SecretKind::Password => SecretKind::PrivateKey,
                                    SecretKind::PrivateKey => SecretKind::Password,
                                };
                            }
                            Key::Backspace => {
                                sf.browse_focused = false;
                                if let Some(b) = sf.active_buf_mut() {
                                    b.pop();
                                }
                            }
                            _ => {
                                if let Some(c) = k.text() {
                                    sf.browse_focused = false;
                                    if let Some(b) = sf.active_buf_mut() {
                                        b.push(c);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    match k.key {
                        Key::Esc => keep = false,
                        Key::Up => *selected = selected.saturating_sub(1),
                        Key::Down => {
                            if !self.vault.secrets.is_empty() {
                                *selected = (*selected + 1).min(self.vault.secrets.len() - 1);
                            }
                        }
                        Key::Char('u') => {
                            self.open_vault_modal(None);
                            return;
                        }
                        Key::Char('a') => {
                            if !self.vault.is_unlocked() {
                                self.notify("Unlock the vault first ([u])", true);
                            } else {
                                *creating = Some(SecretForm::new());
                            }
                        }
                        Key::Char('d') => {
                            if let Some(s) = self.vault.secrets.get(*selected).cloned() {
                                let _ = self.vault.delete_secret(&s.id);
                                self.notify(format!("Deleted secret '{}'", s.id), false);
                                self.after_vault_write(&format!("secret: remove {}", s.id));
                                *selected = selected.saturating_sub(1);
                            }
                        }
                        Key::Char('s') => {
                            self.sync_local_keys_to_vault();
                        }
                        Key::Char('t') => {
                            self.open_totp_backup_modal();
                            if matches!(self.modal, Some(Modal::VaultTotpBackup { .. })) {
                                return;
                            }
                        }
                        _ => {}
                    }
                }
            }

            Modal::SecretPicker(st) => match k.key {
                Key::Esc => {
                    if let Modal::SecretPicker(st) = modal {
                        self.cancel_secret_picker(st);
                    }
                    return;
                }
                Key::Up => st.selected = st.selected.saturating_sub(1),
                Key::Down => {
                    let max = st.filtered(&self.vault.secrets).len();
                    if max > 0 {
                        st.selected = (st.selected + 1).min(max - 1);
                    }
                }
                Key::PageUp => st.selected = st.selected.saturating_sub(8),
                Key::PageDown => {
                    let max = st.filtered(&self.vault.secrets).len();
                    if max > 0 {
                        st.selected = (st.selected + 8).min(max - 1);
                    }
                }
                Key::Backspace => {
                    st.query.pop();
                    st.selected = 0;
                }
                Key::Enter => {
                    self.modal = Some(modal);
                    self.activate_secret_picker_row();
                    return;
                }
                _ => {
                    if let Some(c) = k.text() {
                        st.query.push(c);
                        st.selected = 0;
                    }
                }
            },

            Modal::FilePicker(fp) => {
                if fp.filtering {
                    match k.key {
                        Key::Esc => {
                            fp.filtering = false;
                            fp.filter.clear();
                            fp.selected = fp.selected.min(fp.visible().len());
                        }
                        Key::Enter => {
                            fp.filtering = false;
                        }
                        Key::Backspace => {
                            fp.filter.pop();
                            fp.selected = fp.selected.min(fp.visible().len());
                        }
                        _ => {
                            if let Some(c) = k.text() {
                                fp.filter.push(c);
                                fp.selected = if fp.visible().is_empty() { 0 } else { 1 };
                            }
                        }
                    }
                } else {
                    match k.key {
                        Key::Esc => {
                            if let Modal::FilePicker(fp) = modal {
                                self.cancel_file_picker(fp);
                            }
                            return;
                        }
                        Key::Up => fp.selected = fp.selected.saturating_sub(1),
                        Key::Down => {
                            let max = fp.visible().len();
                            fp.selected = (fp.selected + 1).min(max);
                        }
                        Key::PageUp => fp.selected = fp.selected.saturating_sub(10),
                        Key::PageDown => {
                            let max = fp.visible().len();
                            fp.selected = (fp.selected + 10).min(max);
                        }
                        Key::Backspace => fp.go_parent(),
                        Key::Char('.') => {
                            fp.show_hidden = !fp.show_hidden;
                            fp.refresh();
                        }
                        Key::Char('~') => {
                            let ssh = crate::config::home_dir().join(".ssh");
                            if ssh.is_dir() {
                                fp.set_dir(ssh);
                            } else {
                                fp.set_dir(crate::config::home_dir());
                            }
                        }
                        Key::Char('/') => {
                            fp.filtering = true;
                        }
                        Key::Enter => {
                            self.modal = Some(modal);
                            self.activate_file_picker_row();
                            return;
                        }
                        _ => {}
                    }
                }
            }

            Modal::HostKeyVerify(_) => {
                if matches!(k.key, Key::Char('y') | Key::Char('Y') | Key::Char('n') | Key::Char('N') | Key::Esc) {
                    let accept = matches!(k.key, Key::Char('y') | Key::Char('Y'));
                    if let Modal::HostKeyVerify(ch) = modal {
                        let _ = ch.reply.send(accept);
                    }
                    return;
                }
            }

            Modal::AuthInput { input, .. } => match k.key {
                Key::Esc => {
                    if let Modal::AuthInput { challenge, .. } = modal {
                        let _ = challenge.reply.send(None);
                    }
                    return;
                }
                Key::Enter => {
                    if let Modal::AuthInput { challenge, input } = modal {
                        let _ = challenge.reply.send(Some(input));
                    }
                    return;
                }
                Key::Backspace => {
                    input.pop();
                }
                _ => {
                    if let Some(c) = k.text() {
                        input.push(c);
                    }
                }
            },

            Modal::SftpPrompt { kind, input, browse_focused } => match kind {
                SftpPromptKind::DeleteConfirm { path, is_dir } => {
                    if matches!(k.key, Key::Char('y') | Key::Char('Y')) {
                        if let Some(tab) = self.tabs.get(self.active_tab) {
                            tab.sftp.send(SftpCmd::Delete { path: path.clone(), is_dir: *is_dir });
                        }
                        keep = false;
                    } else if matches!(k.key, Key::Char('n') | Key::Char('N') | Key::Esc) {
                        keep = false;
                    }
                }
                _ => {
                    let allow_browse = matches!(kind, SftpPromptKind::UploadPath);
                    if allow_browse
                        && (k.ctrl('o')
                            || k.key == Key::F(2)
                            || (*browse_focused && matches!(k.key, Key::Enter | Key::Char(' '))))
                    {
                        self.modal = Some(Modal::FilePicker(FilePickerState::open_for_upload(
                            input,
                            &self.cfg.download_dir,
                        )));
                        return;
                    }
                    match k.key {
                        Key::Esc => keep = false,
                        Key::Tab | Key::BackTab | Key::Up | Key::Down if allow_browse => {
                            *browse_focused = !*browse_focused;
                        }
                        Key::Right if allow_browse && !*browse_focused => {
                            *browse_focused = true;
                        }
                        Key::Left if allow_browse && *browse_focused => {
                            *browse_focused = false;
                        }
                        Key::Backspace => {
                            *browse_focused = false;
                            input.pop();
                        }
                        Key::Enter => {
                            let val = input.trim().to_string();
                            if !val.is_empty() {
                                match kind {
                                    SftpPromptKind::Mkdir => {
                                        if let Some(tab) = self.tabs.get(self.active_tab) {
                                            let target = join_remote(&tab.sftp.remote_dir, &val);
                                            tab.sftp.send(SftpCmd::Mkdir(target));
                                        }
                                    }
                                    SftpPromptKind::Rename { old_path } => {
                                        if let Some(tab) = self.tabs.get(self.active_tab) {
                                            let new_path = join_remote(&parent_remote(old_path), &val);
                                            tab.sftp.send(SftpCmd::Rename { old: old_path.clone(), new: new_path });
                                        }
                                    }
                                    SftpPromptKind::Chmod { path } => {
                                        if let Ok(mode) = u32::from_str_radix(&val, 8)
                                            && let Some(tab) = self.tabs.get(self.active_tab)
                                        {
                                            tab.sftp.send(SftpCmd::Chmod { path: path.clone(), mode });
                                        } else {
                                            self.notify("Invalid octal mode (example: 755)", true);
                                        }
                                    }
                                    SftpPromptKind::GoPath => {
                                        if let Some(tab) = self.tabs.get(self.active_tab) {
                                            tab.sftp.send(SftpCmd::List(val));
                                        }
                                    }
                                    SftpPromptKind::UploadPath => {
                                        let local = expand_tilde(&val);
                                        if !local.is_file() {
                                            self.notify(format!("Local file not found: {}", local.display()), true);
                                        } else if let Some(tab) = self.tabs.get(self.active_tab) {
                                            let fname = local.file_name().and_then(|s| s.to_str()).unwrap_or("upload");
                                            let remote = join_remote(&tab.sftp.remote_dir, fname);
                                            self.start_upload(local, remote);
                                        }
                                    }
                                    SftpPromptKind::DownloadPath { remote_path } => {
                                        let local = expand_tilde(&val);
                                        self.start_download(remote_path.clone(), local);
                                    }
                                    SftpPromptKind::DeleteConfirm { .. } => {}
                                }
                            }
                            keep = false;
                        }
                        _ => {
                            if let Some(c) = k.text() {
                                *browse_focused = false;
                                input.push(c);
                            }
                        }
                    }
                }
            },

            Modal::GitConfig(st) => {
                if st.busy.is_some() {
                    // A network/git operation is running; swallow all keys.
                    self.modal = Some(modal);
                    return;
                }
                if k.ctrl('s') && st.step == GitStep::Main {
                    self.modal = Some(modal);
                    self.save_git_config(false);
                    return;
                }
                let skip_saved = st.step == GitStep::Token && !st.saved_token_available;
                let max = st.max_field() as i32;
                let next_field = move |f: usize, dir: i32| -> usize {
                    let mut nf = (f as i32 + dir).rem_euclid(max + 1);
                    if skip_saved && nf == 2 {
                        nf = (nf + dir).rem_euclid(max + 1);
                    }
                    nf as usize
                };
                let mut provider_changed = false;
                match k.key {
                    Key::Esc => match st.step {
                        GitStep::Main => keep = false,
                        GitStep::Token => {
                            st.step = GitStep::Main;
                            st.field = 2;
                            st.error = None;
                        }
                        GitStep::Repos => {
                            st.step = GitStep::Token;
                            st.field = 3;
                            st.error = None;
                        }
                    },
                    Key::Tab => st.field = next_field(st.field, 1),
                    Key::BackTab => st.field = next_field(st.field, -1),
                    Key::Down | Key::Up if st.step == GitStep::Repos && st.field == 1 => {
                        let dir = if k.key == Key::Down { 1 } else { -1 };
                        let filtered = st.filtered_repos();
                        if !filtered.is_empty() {
                            let pos = filtered
                                .iter()
                                .position(|(i, _)| *i == st.repo_selected)
                                .unwrap_or(0) as i32;
                            let npos = (pos + dir).clamp(0, filtered.len() as i32 - 1) as usize;
                            st.repo_selected = filtered[npos].0;
                            let vis = self.modal_layout.list_rect.height.max(1) as usize;
                            if npos < st.repo_scroll {
                                st.repo_scroll = npos;
                            }
                            if npos >= st.repo_scroll + vis {
                                st.repo_scroll = npos + 1 - vis;
                            }
                        }
                    }
                    Key::Down => st.field = next_field(st.field, 1),
                    Key::Up => st.field = next_field(st.field, -1),
                    Key::Left | Key::Right => {
                        let dir = if k.key == Key::Right { 1 } else { -1 };
                        match st.step {
                            GitStep::Main => match st.field {
                                1 => st.auto_sync = !st.auto_sync,
                                2..=4 => st.field = (st.field as i32 + dir).clamp(2, 4) as usize,
                                _ => {}
                            },
                            GitStep::Token if st.field == 0 => {
                                st.provider = st.provider.cycle(dir);
                                st.account.clear();
                                st.error = None;
                                provider_changed = true;
                            }
                            _ => {}
                        }
                    }
                    Key::Backspace => match st.step {
                        GitStep::Main if st.field == 0 => {
                            st.remote.pop();
                        }
                        GitStep::Token if st.field == 1 => {
                            st.token.pop();
                        }
                        GitStep::Repos if st.field == 0 => {
                            st.repo_filter.pop();
                            st.repo_selected = 0;
                            st.repo_scroll = 0;
                        }
                        GitStep::Repos if st.field == 2 => {
                            st.new_name.pop();
                        }
                        _ => {}
                    },
                    Key::Enter | Key::Char(' ') => {
                        let is_enter = k.key == Key::Enter;
                        match st.step {
                            GitStep::Main => match st.field {
                                1 => st.auto_sync = !st.auto_sync,
                                2 => {
                                    st.step = GitStep::Token;
                                    st.field = if st.token.is_empty() { 1 } else { 3 };
                                    st.error = None;
                                }
                                3 => {
                                    self.modal = Some(modal);
                                    self.save_git_config(false);
                                    return;
                                }
                                4 => {
                                    self.modal = Some(modal);
                                    self.save_git_config(true);
                                    return;
                                }
                                _ if is_enter => st.field = next_field(st.field, 1),
                                _ => {}
                            },
                            GitStep::Token => match st.field {
                                2 if st.saved_token_available => {
                                    self.modal = Some(modal);
                                    self.git_use_saved_token();
                                    return;
                                }
                                3 => {
                                    self.modal = Some(modal);
                                    self.git_validate_and_load();
                                    return;
                                }
                                _ if is_enter => st.field = next_field(st.field, 1),
                                _ => {}
                            },
                            GitStep::Repos => match st.field {
                                0 => {
                                    if is_enter && !st.filtered_repos().is_empty() {
                                        st.field = 1;
                                    } else if !is_enter {
                                        st.repo_filter.push(' ');
                                        st.repo_selected = 0;
                                        st.repo_scroll = 0;
                                    }
                                }
                                1 => {
                                    self.modal = Some(modal);
                                    self.git_connect_selected();
                                    return;
                                }
                                2 if is_enter => {
                                    self.modal = Some(modal);
                                    self.git_create_repo();
                                    return;
                                }
                                3 => {
                                    self.modal = Some(modal);
                                    self.git_create_repo();
                                    return;
                                }
                                _ => {}
                            },
                        }
                    }
                    _ => {
                        if let Some(c) = k.text() {
                            match st.step {
                                GitStep::Main if st.field == 0 => st.remote.push(c),
                                GitStep::Token if st.field == 1 => st.token.push(c),
                                GitStep::Repos if st.field == 0 => {
                                    st.repo_filter.push(c);
                                    st.repo_selected = 0;
                                    st.repo_scroll = 0;
                                }
                                GitStep::Repos
                                    if st.field == 2
                                        && (c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) =>
                                {
                                    st.new_name.push(c);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if provider_changed {
                    st.saved_token_available = self.vault.is_unlocked()
                        && self
                            .vault
                            .secrets
                            .iter()
                            .any(|s| s.id == git_token_secret_id(st.provider));
                }
            }

            Modal::QuickEditor { tab_id, remote_path, lines, row, col, scroll, dirty } => {
                if k.ctrl('s') {
                    let body = lines.join("\n");
                    if let Some(tab) = self.tabs.iter().find(|t| t.id == *tab_id) {
                        tab.sftp.send(SftpCmd::WriteText {
                            remote: remote_path.clone(),
                            content: body,
                        });
                    }
                    *dirty = false;
                } else {
                    match k.key {
                        Key::Esc => keep = false,
                        Key::Up => {
                            *row = row.saturating_sub(1);
                            *col = (*col).min(lines[*row].chars().count());
                            if *row < *scroll {
                                *scroll = *row;
                            }
                        }
                        Key::Down => {
                            if *row + 1 < lines.len() {
                                *row += 1;
                                *col = (*col).min(lines[*row].chars().count());
                                if *row >= *scroll + 18 {
                                    *scroll += 1;
                                }
                            }
                        }
                        Key::Left => *col = col.saturating_sub(1),
                        Key::Right => {
                            let len = lines[*row].chars().count();
                            *col = (*col + 1).min(len);
                        }
                        Key::Home => *col = 0,
                        Key::End => *col = lines[*row].chars().count(),
                        Key::Enter => {
                            let chars: Vec<char> = lines[*row].chars().collect();
                            let left: String = chars[..*col].iter().collect();
                            let right: String = chars[*col..].iter().collect();
                            lines[*row] = left;
                            lines.insert(*row + 1, right);
                            *row += 1;
                            *col = 0;
                            *dirty = true;
                        }
                        Key::Backspace => {
                            if *col > 0 {
                                let mut chars: Vec<char> = lines[*row].chars().collect();
                                chars.remove(*col - 1);
                                lines[*row] = chars.into_iter().collect();
                                *col -= 1;
                                *dirty = true;
                            } else if *row > 0 {
                                let cur = lines.remove(*row);
                                *row -= 1;
                                *col = lines[*row].chars().count();
                                lines[*row].push_str(&cur);
                                *dirty = true;
                            }
                        }
                        _ => {
                            if let Some(c) = k.text() {
                                let mut chars: Vec<char> = lines[*row].chars().collect();
                                chars.insert(*col, c);
                                lines[*row] = chars.into_iter().collect();
                                *col += 1;
                                *dirty = true;
                            }
                        }
                    }
                }
            }

            Modal::GitConflict { files, selected, .. } => match k.key {
                Key::Esc => keep = false,
                Key::Up => {
                    *selected = selected.saturating_sub(1);
                    if let Some(f) = files.get(*selected).cloned() {
                        self.load_conflict_diff(f);
                    }
                }
                Key::Down => {
                    if !files.is_empty() {
                        *selected = (*selected + 1).min(files.len() - 1);
                        if let Some(f) = files.get(*selected).cloned() {
                            self.load_conflict_diff(f);
                        }
                    }
                }
                Key::Char('l') | Key::Char('L') | Key::Char('r') | Key::Char('R') => {
                    let choice = if matches!(k.key, Key::Char('l') | Key::Char('L')) {
                        ConflictChoice::KeepLocal
                    } else {
                        ConflictChoice::TakeRemote
                    };
                    if let Some(file) = files.get(*selected).cloned() {
                        let repo = self.cfg.repo_dir.clone();
                        let tx = self.git_tx.clone();
                        let waker = self.waker.clone();
                        self.rt.spawn(async move {
                            let res = git::resolve_conflict(&repo, &file, choice).await;
                            let _ = tx.send(GitMsg::ConflictResolved { remaining: res });
                            waker();
                        });
                    }
                }
                Key::Char('a') | Key::Char('A') => {
                    let repo = self.cfg.repo_dir.clone();
                    let tx = self.git_tx.clone();
                    let waker = self.waker.clone();
                    self.rt.spawn(async move {
                        let _ = git::abort_rebase(&repo).await;
                        let st = git::status(&repo).await;
                        let _ = tx.send(GitMsg::Status(st));
                        waker();
                    });
                    keep = false;
                }
                _ => {}
            },

            Modal::Settings { selected } => match k.key {
                Key::Esc => {
                    let _ = self.cfg.save();
                    keep = false;
                }
                Key::Up => *selected = (*selected + 7) % 8,
                Key::Down => *selected = (*selected + 1) % 8,
                Key::Left | Key::Right | Key::Enter | Key::Char(' ') => {
                    let row = *selected;
                    let dir: i32 = if k.key == Key::Left { -1 } else { 1 };
                    self.modal = Some(modal);
                    self.apply_settings_action(row, dir);
                    return;
                }
                _ => {}
            },
        }

        if keep {
            self.modal = Some(modal);
        }
    }

    pub fn draw(&mut self, f: &mut Frame, is_crt: bool) {
        self.is_crt = is_crt;
        self.hits.clear();
        self.modal_layout = ModalLayout::default();

        let area = f.area();
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(4), Constraint::Length(1)])
            .split(area);

        self.render_top_bar(f, root[0], is_crt);

        let mut constraints = Vec::new();
        if self.cfg.show_hosts_panel {
            constraints.push(Constraint::Length(self.cfg.hosts_width.min(area.width / 3).max(18)));
        }
        constraints.push(Constraint::Min(24));
        if self.cfg.show_sftp_panel {
            constraints.push(Constraint::Length(self.cfg.sftp_width.min(area.width / 2).max(24)));
        }

        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(constraints)
            .split(root[1]);

        let mut p_idx = 0;
        self.hosts_rect = Rect::default();
        self.term_rect = Rect::default();
        self.sftp_rect = Rect::default();

        if self.cfg.show_hosts_panel {
            self.hosts_rect = panes[p_idx];
            p_idx += 1;
            self.cached_host_rows = render_hosts_pane(
                f,
                self.hosts_rect,
                &self.vault.hosts,
                &self.tabs,
                &self.host_filter,
                self.filtering_hosts,
                self.host_selected,
                self.focus == Focus::Hosts && self.modal.is_none(),
                &self.theme,
                &mut self.hits,
            );
        }

        self.term_rect = panes[p_idx];
        p_idx += 1;
        let active = self.tabs.get(self.active_tab);
        self.term_inner = render_terminal_pane(
            f,
            self.term_rect,
            active,
            self.focus == Focus::Terminal && self.modal.is_none(),
            &self.theme,
            self.cfg.tint_terminal_ansi,
            self.vault.hosts.len(),
            &mut self.hits,
        );
        if self.cfg.show_sftp_panel {
            self.sftp_rect = panes[p_idx];
            let sftp = self.tabs.get(self.active_tab).map(|t| &t.sftp);
            render_remote_sftp_pane(
                f,
                self.sftp_rect,
                sftp,
                self.focus == Focus::SftpRemote && self.modal.is_none(),
                &self.theme,
                &mut self.hits,
            );
        }

        self.render_bottom_bar(f, root[2]);

        if let Some(modal) = &self.modal {
            self.modal_layout = render_modal(
                f,
                area,
                modal,
                &self.theme,
                &self.cfg,
                &self.vault.secrets,
                self.vault.is_unlocked(),
            );
        }

        if let Some(hover_path) = &self.drag_hover_file {
            let fname = hover_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file");
            let target_area = if self.modal.is_none() && self.sftp_rect.width >= 20 && self.sftp_rect.height >= 5 {
                self.sftp_rect
            } else {
                area
            };
            let popup = modals::centered_rect(76, 5, target_area);
            f.render_widget(ratatui::widgets::Clear, popup);
            let msg = if matches!(self.modal, Some(Modal::HostEditor(_)) | Some(Modal::SecretManager { creating: Some(_), .. })) {
                format!("Release to select key file: {fname}")
            } else if let Some(tab) = self.tabs.get(self.active_tab) {
                format!("Release to upload '{fname}' -> {}", tab.sftp.remote_dir)
            } else {
                "Connect an SSH host first to upload via SFTP".to_string()
            };
            let blk = ratatui::widgets::Block::default()
                .title(" DROP TO UPLOAD ")
                .title_style(self.theme.accent())
                .borders(ratatui::widgets::Borders::ALL)
                .border_style(self.theme.border(true))
                .style(self.theme.selected());
            let inner = blk.inner(popup);
            f.render_widget(blk, popup);
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(msg, self.theme.selected())))
                    .alignment(ratatui::layout::Alignment::Center),
                inner,
            );
        }
    }

    fn render_top_bar(&mut self, f: &mut Frame, area: Rect, is_crt: bool) {
        let mut x = area.x;
        let logo = " [N7-SSH] ";
        let logo_w = logo.chars().count() as u16;
        self.hits.push((Rect::new(x, area.y, logo_w, 1), HitAction::ShowHelp));
        x = x.saturating_add(logo_w + 1);

        let mut left_spans = vec![
            Span::styled(logo, self.theme.selected()),
            Span::styled(" ", self.theme.bar()),
        ];

        if self.tabs.is_empty() {
            left_spans.push(Span::styled("No active sessions", self.theme.bar()));
        } else {
            for (i, t) in self.tabs.iter().enumerate() {
                let active = i == self.active_tab;
                let st = if active { self.theme.selected() } else { self.theme.bar() };
                let mark = match t.status {
                    SessionStatus::Connected => "*",
                    SessionStatus::Connecting => "~",
                    SessionStatus::Error => "!",
                    SessionStatus::Disconnected => "x",
                };
                let body = format!(" {}:{} {mark} ", i + 1, t.title);
                let close = "× ";
                let body_w = body.chars().count() as u16;
                let close_w = close.chars().count() as u16;
                self.hits.push((Rect::new(x, area.y, body_w, 1), HitAction::SelectTab(i)));
                self.hits.push((Rect::new(x + body_w, area.y, close_w, 1), HitAction::CloseTab(i)));
                x = x.saturating_add(body_w + close_w + 1);
                left_spans.push(Span::styled(body, st));
                left_spans.push(Span::styled(close, st));
                left_spans.push(Span::styled(" ", self.theme.bar()));
            }
        }

        let git_badge = self.git_state.badge();
        let git_style = match self.git_state {
            GitState::Synced | GitState::NoRemote { dirty: 0 } => self.theme.badge_ok(),
            GitState::Conflict(_) | GitState::Error(_) => self.theme.badge_err(),
            _ => self.theme.badge_warn(),
        };
        let vault_badge = if self.vault.is_unlocked() {
            ("VAULT:OPEN", self.theme.badge_ok())
        } else {
            ("VAULT:LOCK", self.theme.badge_warn())
        };
        let mode_badge = if is_crt && self.cfg.crt_effect {
            "CRT:ON"
        } else if is_crt {
            "CRT:OFF"
        } else {
            "TUI"
        };

        let git_str = format!(" {git_badge} ");
        let vault_str = vault_badge.0;
        let mode_str = format!(" {mode_badge} ");
        let right_w = git_str.chars().count() + 1 + vault_str.chars().count() + 1 + mode_str.chars().count();
        let left_len: usize = left_spans.iter().map(|s| s.content.chars().count()).sum();
        let pad = (area.width as usize).saturating_sub(left_len + right_w);

        let rx_git = area.x + (left_len + pad) as u16;
        let git_w = git_str.chars().count() as u16;
        let rx_vault = rx_git + git_w + 1;
        let vault_w = vault_str.chars().count() as u16;
        let rx_mode = rx_vault + vault_w + 1;
        let mode_w = mode_str.chars().count() as u16;

        let right_limit = area.x + area.width;
        if rx_git < right_limit {
            self.hits.push((Rect::new(rx_git, area.y, git_w.min(right_limit - rx_git), 1), HitAction::GitSync));
        }
        if rx_vault < right_limit {
            self.hits.push((
                Rect::new(rx_vault, area.y, vault_w.min(right_limit - rx_vault), 1),
                HitAction::ToggleVaultLock,
            ));
        }
        if is_crt && rx_mode < right_limit {
            self.hits.push((Rect::new(rx_mode, area.y, mode_w.min(right_limit - rx_mode), 1), HitAction::ToggleCrt));
        }

        left_spans.push(Span::styled(" ".repeat(pad), self.theme.bar()));
        left_spans.push(Span::styled(git_str, git_style));
        left_spans.push(Span::styled(" ", self.theme.bar()));
        left_spans.push(Span::styled(vault_str, vault_badge.1));
        left_spans.push(Span::styled(" ", self.theme.bar()));
        left_spans.push(Span::styled(mode_str, self.theme.bar()));

        f.render_widget(Paragraph::new(Line::from(left_spans)).style(self.theme.bar()), area);
    }

    fn render_bottom_bar(&mut self, f: &mut Frame, area: Rect) {
        if let Some((msg, is_err, _)) = &self.toast {
            self.hits.push((area, HitAction::ClearToast));
            let st = if *is_err { self.theme.badge_err() } else { self.theme.badge_ok() };
            f.render_widget(Paragraph::new(Span::styled(format!(" {msg}"), st)).style(self.theme.bar()), area);
            return;
        }
        let items = [
            ("F1 Help", HitAction::ShowHelp),
            ("F2 Hosts", HitAction::ToggleHosts),
            ("F3 SFTP", HitAction::ToggleSftp),
            ("F4 Git-Config", HitAction::OpenGitConfig),
            ("F5 Git-Sync", HitAction::GitSync),
            ("F6 CRT/Theme", HitAction::OpenSettings),
            ("F10 Lock", HitAction::ToggleVaultLock),
            ("Alt+←/→ Pane", HitAction::CycleFocus),
            ("Ctrl+Q Quit", HitAction::Quit),
        ];
        let mut spans = vec![Span::styled(" ", self.theme.bar())];
        let mut x = area.x + 1;
        let right = area.x + area.width;
        for (idx, (lbl, act)) in items.iter().enumerate() {
            if idx > 0 {
                spans.push(Span::styled("  ", self.theme.bar()));
                x = x.saturating_add(2);
            }
            let w = lbl.chars().count() as u16;
            if x < right {
                self.hits.push((Rect::new(x, area.y, w.min(right - x), 1), *act));
            }
            spans.push(Span::styled(*lbl, self.theme.bar()));
            x = x.saturating_add(w);
        }
        f.render_widget(Paragraph::new(Line::from(spans)).style(self.theme.bar()), area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    fn make_test_app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.repo_dir = dir.path().join("repo");
        cfg.download_dir = dir.path().to_path_buf();
        let mut app = App::new(cfg, Arc::new(|| {})).unwrap();
        // Keep TOTP state inside the temp dir instead of the real ~/.config.
        app.vault.set_totp_secret_path(dir.path().join("totp.secret"));
        (dir, app)
    }

    fn draw_frame(app: &mut App, w: u16, h: u16) {
        let backend = TestBackend::new(w, h);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| app.draw(f, true)).unwrap();
    }

    #[test]
    fn menu_clicks_open_modals_and_toggle_settings() {
        let (_dir, mut app) = make_test_app();
        draw_frame(&mut app, 120, 35);

        // Find F6 CRT/Theme button on bottom bar and click it
        let (f6_rect, _) = app
            .hits
            .iter()
            .find(|(_, a)| *a == HitAction::OpenSettings)
            .copied()
            .expect("F6 button hit region should exist");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: f6_rect.x + 1,
            y: f6_rect.y,
            double: false,
            mods: Default::default(),
        });
        assert!(matches!(app.modal, Some(Modal::Settings { .. })));

        // Draw Settings modal and click row 2 (CRT Effect Master) to toggle it off
        draw_frame(&mut app, 120, 35);
        let before = app.cfg.crt_effect;
        let (row2, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::SettingsRow(2))
            .copied()
            .expect("SettingsRow(2) hit region should exist");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: row2.x + 2,
            y: row2.y,
            double: false,
            mods: Default::default(),
        });
        assert_eq!(app.cfg.crt_effect, !before);

        // Click Close button to dismiss Settings
        let (close_r, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::Close)
            .copied()
            .expect("Close button hit region should exist");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: close_r.x + 1,
            y: close_r.y,
            double: false,
            mods: Default::default(),
        });
        assert!(app.modal.is_none());
    }

    #[test]
    fn host_editor_key_file_picker_and_paste_flow() {
        let (dir, mut app) = make_test_app();
        let key_dir = dir.path().join("mykeys");
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_file = key_dir.join("id_ed25519_prod");
        std::fs::write(&key_file, "DUMMY-KEY").unwrap();

        // Open Host Editor via clicking [a]dd button
        draw_frame(&mut app, 120, 35);
        let (add_r, _) = app
            .hits
            .iter()
            .find(|(_, a)| *a == HitAction::HostAdd)
            .copied()
            .expect("HostAdd button should exist");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: add_r.x + 1,
            y: add_r.y,
            double: false,
            mods: Default::default(),
        });
        assert!(matches!(app.modal, Some(Modal::HostEditor(_))));

        // Paste hostname into field 2 after clicking field 2
        draw_frame(&mut app, 120, 35);
        let (f2, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::HostField(2))
            .copied()
            .unwrap();
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: f2.x + 1,
            y: f2.y,
            double: false,
            mods: Default::default(),
        });
        app.handle_paste("10.20.30.40\n".into());

        // Cycle Auth Mode twice (0=Agent -> 1=Secret -> 2=KeyFile) by clicking Auth Mode row
        for _ in 0..2 {
            let (auth_r, _) = app
                .modal_layout
                .hits
                .iter()
                .find(|(_, c)| *c == ModalClick::HostCycleAuth(1))
                .copied()
                .unwrap();
            app.handle_mouse(MouseEv {
                kind: MouseKind::Down(Button::Left),
                x: auth_r.x + 2,
                y: auth_r.y,
                double: false,
                mods: Default::default(),
            });
            draw_frame(&mut app, 120, 35);
        }

        // Click [ Browse... ] button
        let (browse_r, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::HostBrowseKey)
            .copied()
            .expect("Browse button should appear for Local Key File auth");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: browse_r.x + 2,
            y: browse_r.y,
            double: false,
            mods: Default::default(),
        });
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));

        // Point picker to our temp key_dir, draw, and double-click the key row
        if let Some(Modal::FilePicker(fp)) = &mut app.modal {
            fp.set_dir(key_dir.clone());
        }
        draw_frame(&mut app, 120, 35);
        let (key_row_r, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::FilePickerRow(1))
            .copied()
            .expect("FilePickerRow(1) should exist");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: key_row_r.x + 2,
            y: key_row_r.y,
            double: true,
            mods: Default::default(),
        });

        // Should return to HostEditor with host preserved and auth_value set to our key file!
        match &app.modal {
            Some(Modal::HostEditor(form)) => {
                assert_eq!(form.host.trim(), "10.20.30.40");
                assert_eq!(form.auth_idx, 2);
                assert!(form.auth_value.ends_with("id_ed25519_prod"), "got: {}", form.auth_value);
            }
            _ => panic!("expected HostEditor after picking key file"),
        }
    }

    #[test]
    fn terminal_drag_and_word_selection_extracts_text() {
        let screen = VteScreen::new(40, 10);
        screen.feed(b"hello retro_world\r\nsecond line here\r\n");

        // Double-click word selection on "retro_world" (col 8, row 0)
        screen.select_word(8, 0);
        assert_eq!(screen.selected_text().as_deref(), Some("retro_world"));

        // Drag selection across two lines
        screen.start_selection(0, 0);
        screen.update_selection(10, 1);
        assert_eq!(screen.selected_text().as_deref(), Some("hello retro_world\nsecond line"));

        screen.clear_selection();
        assert!(!screen.has_selection());
        assert!(screen.selected_text().is_none());
    }

    #[test]
    fn drag_and_drop_file_into_host_editor_and_sftp_queue() {
        let (dir, mut app) = make_test_app();
        let f1 = dir.path().join("deploy.tar.gz");
        let f2 = dir.path().join("id_ed25519_drop");
        std::fs::write(&f1, b"archive-bytes").unwrap();
        std::fs::write(&f2, b"key-bytes").unwrap();

        // 1. Dropping a key file while HostEditor is open fills auth_value & switches to Local Key File
        app.modal = Some(Modal::HostEditor(HostForm::new_empty()));
        app.handle_event(Event::HoveredFile(f2.clone()));
        assert!(app.drag_hover_file.is_some());
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::DroppedFile(f2.clone()));
        assert!(app.drag_hover_file.is_none());
        match &app.modal {
            Some(Modal::HostEditor(form)) => {
                assert_eq!(form.auth_idx, 2);
                assert!(form.auth_value.ends_with("id_ed25519_drop"));
            }
            _ => panic!("expected HostEditor"),
        }

        // 2. Dropping a file with an active SSH tab auto-opens SFTP panel & sends SftpCmd::Upload
        app.modal = None;
        app.cfg.show_sftp_panel = false;
        let (shell_tx, _shell_rx) = mpsc::unbounded_channel();
        let (sftp_tx, mut sftp_rx) = mpsc::unbounded_channel();
        let mut sftp = SftpState::new(true);
        sftp.tx = Some(sftp_tx);
        sftp.remote_dir = "/srv/app".into();
        app.tabs.push(SessionTab {
            id: 1,
            host_id: "h1".into(),
            title: "prod".into(),
            status: SessionStatus::Connected,
            spec: ConnectSpec {
                host_id: "h1".into(),
                host_name: "prod".into(),
                addr: "127.0.0.1".into(),
                port: 22,
                user: "root".into(),
                auth: ResolvedAuth::Agent,
                sftp_default_dir: None,
                follow_cwd: true,
                jump: None,
                known_hosts_override: None,
                trust_any_host_key_for_test: false,
            },
            screen: VteScreen::new(80, 24),
            shell_tx,
            sftp,
        });
        app.active_tab = 0;

        app.handle_event(Event::DroppedFile(f1.clone()));
        assert!(app.cfg.show_sftp_panel, "dropping file should auto-open SFTP panel");
        match sftp_rx.try_recv().expect("should dispatch SftpCmd::Upload immediately") {
            SftpCmd::Upload { local, remote, .. } => {
                assert_eq!(local, f1);
                assert_eq!(remote, "/srv/app/deploy.tar.gz");
            }
            other => panic!("unexpected SftpCmd: {other:?}"),
        }

        // 3. Dropping a folder queues EnsureDir + files recursively, and bracketed-paste drop works in SFTP focus
        let folder = dir.path().join("release");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("a.txt"), b"a").unwrap();
        std::fs::write(folder.join("sub/b.txt"), b"b").unwrap();
        app.tabs[0].sftp.active_cancel = None;
        app.focus = Focus::SftpRemote;
        app.handle_event(Event::Paste(format!("'{}'", folder.display())));
        let mut cmds = Vec::new();
        while let Ok(c) = sftp_rx.try_recv() {
            cmds.push(c);
        }
        assert!(matches!(cmds.first(), Some(SftpCmd::EnsureDir(p)) if p == "/srv/app/release"));
        assert!(matches!(cmds.get(1), Some(SftpCmd::Upload { remote, .. }) if remote == "/srv/app/release/a.txt"));
        assert!(!app.tabs[0].sftp.pending_uploads.is_empty());

        // 4. Clicking [x] on the active SFTP transfer bar cancels the transfer AND clears pending uploads
        let cancel_flag = Arc::new(AtomicBool::new(false));
        app.tabs[0].sftp.active_cancel = Some(cancel_flag.clone());
        app.tabs[0].sftp.active_transfer = Some(crate::ssh::sftp::TransferProgress {
            id: 99,
            dir: crate::ssh::sftp::TransferDir::Upload,
            name: "big.bin".into(),
            done: 50,
            total: 100,
            bytes_per_sec: 1024,
            finished: false,
            error: None,
        });
        draw_frame(&mut app, 120, 35);
        let (cancel_rect, _) = app
            .hits
            .iter()
            .find(|(_, a)| *a == HitAction::SftpCancelTransfer)
            .copied()
            .expect("clickable [x] cancel button should be registered on active transfer row");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: cancel_rect.x,
            y: cancel_rect.y,
            double: false,
            mods: Default::default(),
        });
        assert!(cancel_flag.load(Ordering::Relaxed), "cancel flag should be set");
        assert!(app.tabs[0].sftp.pending_uploads.is_empty(), "queued uploads should be cleared on cancel");
    }

    #[test]
    fn keyboard_browse_and_f4_git_config_modal() {
        let (_dir, mut app) = make_test_app();

        // 1. F4 opens Git Config modal, Tab navigates fields, typing sets remote, Enter on Save persists it
        app.handle_event(Event::Key(KeyEv { key: Key::F(4), mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.step == GitStep::Main && st.field == 0));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Paste("git@github.com:user/vault.git".into()));
        // Tab -> field 1 (Auto-Sync), Space toggles it, Tab x2 -> field 3 (Save), Enter saves
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        let prev_auto = app.cfg.auto_sync;
        app.handle_event(Event::Key(KeyEv { key: Key::Char(' '), mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none());
        assert_eq!(app.cfg.git_remote, "git@github.com:user/vault.git");
        assert_eq!(app.cfg.auto_sync, !prev_auto);
        // Manual URL means "existing git auth": any token provider is cleared.
        assert_eq!(app.cfg.git_provider, "");

        // 2. Host Editor: navigating with Tab to [ Browse... ] and hitting Enter opens FilePicker
        let mut form = HostForm::new_empty();
        form.auth_idx = 2; // Local Key File
        form.field = 6;    // Key Path input
        app.modal = Some(Modal::HostEditor(form));
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::HostEditor(f)) if f.field == 6 && f.browse_focused));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));
        app.handle_event(Event::Key(KeyEv { key: Key::Esc, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::HostEditor(f)) if !f.browse_focused));
        app.modal = None;

        // 3. Token wizard: Main -> Token step, provider cycles, repos step filters & selects
        app.handle_event(Event::Key(KeyEv { key: Key::F(4), mods: Default::default() }));
        // Tab twice -> field 2 (Token Setup), Enter opens Token step focused on token input
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.step == GitStep::Token && st.field == 1));
        draw_frame(&mut app, 120, 35);
        // Up -> provider selector, Right cycles GitHub -> GitLab
        app.handle_event(Event::Key(KeyEv { key: Key::Up, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Right, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.provider == GitProvider::GitLab));
        // Token input is masked but stored; validate with no token shows an error instead of spawning
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        app.handle_event(Event::Paste("glpat-test-token".into()));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.token == "glpat-test-token"));
        // Simulate a successful validation by loading fake repos into the state
        if let Some(Modal::GitConfig(st)) = &mut app.modal {
            st.account = "alice".into();
            st.repos = vec![
                RemoteRepo {
                    full_name: "alice/notes".into(),
                    name: "notes".into(),
                    private: true,
                    description: "misc".into(),
                    https_url: "https://gitlab.com/alice/notes.git".into(),
                    ssh_url: "git@gitlab.com:alice/notes.git".into(),
                    is_n7ssh: false,
                },
                RemoteRepo {
                    full_name: "alice/n7-vault".into(),
                    name: "n7-vault".into(),
                    private: true,
                    description: "n7ssh vault".into(),
                    https_url: "https://gitlab.com/alice/n7-vault.git".into(),
                    ssh_url: "git@gitlab.com:alice/n7-vault.git".into(),
                    is_n7ssh: true,
                },
            ];
            st.step = GitStep::Repos;
            st.field = 1;
            st.repo_selected = 1;
        }
        draw_frame(&mut app, 120, 35);
        // Search filter narrows the list to the n7ssh-marked repo
        app.handle_event(Event::Key(KeyEv { key: Key::BackTab, mods: Default::default() })); // field 0 = search
        for c in "vault".chars() {
            app.handle_event(Event::Key(KeyEv { key: Key::Char(c), mods: Default::default() }));
        }
        if let Some(Modal::GitConfig(st)) = &app.modal {
            let filtered = st.filtered_repos();
            assert_eq!(filtered.len(), 1);
            assert_eq!(filtered[0].1.full_name, "alice/n7-vault");
        } else {
            panic!("git modal closed unexpectedly");
        }
        // Enter moves focus to the list; Esc goes back to Token step, then Main, then closes
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.step == GitStep::Repos && st.field == 1));
        app.handle_event(Event::Key(KeyEv { key: Key::Esc, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.step == GitStep::Token));
        app.handle_event(Event::Key(KeyEv { key: Key::Esc, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::GitConfig(st)) if st.step == GitStep::Main));
        app.handle_event(Event::Key(KeyEv { key: Key::Esc, mods: Default::default() }));
        assert!(app.modal.is_none());

        // 4. SFTP Upload Prompt: Tab focuses [ Browse... ], Enter opens FilePicker
        app.modal = Some(Modal::SftpPrompt {
            kind: SftpPromptKind::UploadPath,
            input: "/tmp/".into(),
            browse_focused: false,
        });
        app.handle_event(Event::Key(KeyEv { key: Key::Tab, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::SftpPrompt { browse_focused: true, .. })));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));
    }

    #[test]
    fn f10_totp_vault_enroll_lock_and_unlock_flow() {
        let (dir, mut app) = make_test_app();
        let secret_path = dir.path().join("totp.secret");

        // F10 with no vault opens TOTP enrollment with a fresh Base32 secret.
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        let secret = match &app.modal {
            Some(Modal::VaultTotpSetup { secret, uri, .. }) => {
                assert!(uri.starts_with("otpauth://totp/n7ssh:vault?secret="));
                assert!(uri.contains(secret.as_str()));
                secret.clone()
            }
            _ => panic!("expected TOTP setup modal"),
        };
        assert_eq!(secret.len(), 32);
        assert!(!secret_path.exists(), "secret is written only after a valid confirmation code");
        draw_frame(&mut app, 120, 35);

        let code = totp::code_for_secret(&secret, totp::now_secs()).unwrap();
        let wrong = if code == "000000" { "000001" } else { "000000" };
        for c in wrong.chars() {
            app.handle_event(Event::Key(KeyEv { key: Key::Char(c), mods: Default::default() }));
        }
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::VaultTotpSetup { error: Some(_), code, .. }) if code.is_empty()));
        assert_eq!(app.vault.vault_mode(), VaultMode::None);

        app.handle_event(Event::Paste(code.clone()));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none(), "setup modal should close after a valid code");
        assert!(app.vault.is_unlocked());
        assert_eq!(app.vault.vault_mode(), VaultMode::Totp);
        assert!(secret_path.exists());

        // F10 locks, F10 again asks for the TOTP code (local secret already present).
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        assert!(!app.vault.is_unlocked());
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::VaultTotpUnlock { need_secret: false, .. })));
        draw_frame(&mut app, 120, 35);
        let fresh = totp::code_for_secret(&secret, totp::now_secs()).unwrap();
        app.handle_event(Event::Paste(fresh));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none());
        assert!(app.vault.is_unlocked());

        // Second PC: local secret is gone, so unlock asks for Base32 secret + code.
        app.vault.lock();
        std::fs::remove_file(&secret_path).unwrap();
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        assert!(matches!(
            &app.modal,
            Some(Modal::VaultTotpUnlock { need_secret: true, focus_secret: true, .. })
        ));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Paste(secret.clone()));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::VaultTotpUnlock { focus_secret: false, .. })));
        let fresh2 = totp::code_for_secret(&secret, totp::now_secs()).unwrap();
        app.handle_event(Event::Paste(fresh2));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none());
        assert!(app.vault.is_unlocked());
        assert!(secret_path.exists(), "entered Base32 secret is saved locally after unlock");
    }

    #[test]
    fn host_editor_vault_secret_search_picker_flow() {
        let (_dir, mut app) = make_test_app();
        let totp_secret = totp::generate_secret();
        let code = totp::code_for_secret(&totp_secret, totp::now_secs()).unwrap();
        app.vault.init_totp_vault(&totp_secret, &code, totp::now_secs()).unwrap();
        for (id, label, kind) in [
            ("edge-key", "Edge bastion key", SecretKind::PrivateKey),
            ("prod-db", "Production database", SecretKind::Password),
            ("staging-db", "Staging database", SecretKind::Password),
        ] {
            app.vault
                .save_secret(
                    id,
                    &SecretPayload { kind, label: label.into(), secret: "value".into(), passphrase: None },
                )
                .unwrap();
        }

        // Vault Secret auth offers a Search Vault action on the Secret ID row.
        let mut form = HostForm::new_empty();
        form.host = "10.0.0.5".into();
        form.user = "root".into();
        form.auth_idx = 1;
        form.field = 6;
        app.modal = Some(Modal::HostEditor(form));
        draw_frame(&mut app, 120, 35);
        assert!(app.modal_layout.hits.iter().any(|(_, c)| *c == ModalClick::HostBrowseSecret));

        // Enter on the Secret ID field opens the picker; typing filters by ID or label.
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::SecretPicker(st)) if st.query.is_empty() && st.selected == 0));
        app.handle_event(Event::Paste("prod".into()));
        assert!(matches!(&app.modal, Some(Modal::SecretPicker(st)) if st.query == "prod"));
        draw_frame(&mut app, 120, 35);
        assert!(app.modal_layout.hits.iter().any(|(_, c)| *c == ModalClick::SecretPickerRow(0)));
        assert!(!app.modal_layout.hits.iter().any(|(_, c)| *c == ModalClick::SecretPickerRow(1)));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        match &app.modal {
            Some(Modal::HostEditor(f)) => {
                assert_eq!(f.host, "10.0.0.5");
                assert_eq!(f.auth_idx, 1);
                assert_eq!(f.field, 6);
                assert_eq!(f.auth_value, "prod-db");
            }
            _ => panic!("expected HostEditor after choosing secret"),
        }

        // F2 reopens the picker; label search + Down selects the second match.
        app.handle_event(Event::Key(KeyEv { key: Key::F(2), mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::SecretPicker(_))));
        app.handle_event(Event::Paste("database".into()));
        app.handle_event(Event::Key(KeyEv { key: Key::Down, mods: Default::default() }));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::HostEditor(f)) if f.auth_value == "staging-db"));

        // Locked vault metadata is still searchable by ID.
        app.vault.lock();
        app.handle_event(Event::Key(KeyEv { key: Key::F(2), mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::SecretPicker(_))));
        app.handle_event(Event::Paste("edge".into()));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::HostEditor(f)) if f.auth_value == "edge-key"));

        // Clicking [ Search Vault ] also opens the picker; Esc returns to HostEditor unchanged.
        draw_frame(&mut app, 120, 35);
        let (btn, _) = app
            .modal_layout
            .hits
            .iter()
            .find(|(_, c)| *c == ModalClick::HostBrowseSecret)
            .copied()
            .expect("Search Vault button should have a hit box");
        app.handle_mouse(MouseEv {
            kind: MouseKind::Down(Button::Left),
            x: btn.x + 1,
            y: btn.y,
            double: false,
            mods: Default::default(),
        });
        assert!(matches!(&app.modal, Some(Modal::SecretPicker(_))));
        app.handle_event(Event::Key(KeyEv { key: Key::Esc, mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::HostEditor(f)) if f.auth_value == "edge-key" && f.field == 6));

        // Saving stores the picked secret ID on the host.
        app.handle_event(Event::Key(KeyEv {
            key: Key::Char('s'),
            mods: crate::input::Mods { ctrl: true, ..Default::default() },
        }));
        assert!(app.modal.is_none());
        let saved = app.vault.hosts.iter().find(|h| h.host == "10.0.0.5").expect("host should be saved");
        assert!(matches!(&saved.auth, AuthMethod::Secret { secret_id } if secret_id == "edge-key"));
    }

    #[test]
    fn totp_setup_modal_draws_qr_matrix_from_buffer() {
        use ratatui::style::Color;

        let (_dir, mut app) = make_test_app();
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        let (qr, uri) = match &app.modal {
            Some(Modal::VaultTotpSetup { qr, uri, .. }) => (qr.clone(), uri.clone()),
            _ => panic!("expected TOTP setup modal"),
        };
        let n = qr.len();
        assert!(n >= 21 && qr.iter().all(|row| row.len() == n));
        assert_eq!(totp::qr_matrix(&uri).unwrap(), qr);

        let backend = TestBackend::new(120, 40);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| app.draw(f, true)).unwrap();
        let buf = term.backend().buffer();

        let is_bw = |c: Color| matches!(c, Color::Rgb(0, 0, 0) | Color::Rgb(255, 255, 255));
        let qr_cell = |x: u16, y: u16| -> Option<(bool, bool)> {
            let cell = buf.get(x, y);
            if cell.symbol() == "▀" && is_bw(cell.fg) && is_bw(cell.bg) {
                Some((cell.fg == Color::Rgb(0, 0, 0), cell.bg == Color::Rgb(0, 0, 0)))
            } else {
                None
            }
        };

        let mut block: Option<(u16, u16, usize)> = None;
        for y in 0..buf.area.height {
            let xs: Vec<u16> = (0..buf.area.width).filter(|&x| qr_cell(x, y).is_some()).collect();
            if !xs.is_empty() {
                assert!(xs.windows(2).all(|w| w[1] == w[0] + 1), "QR cells should be contiguous");
                block = Some((y, xs[0], xs.len()));
                break;
            }
        }
        let (y0, x0, total) = block.expect("QR block should be drawn in the setup modal");
        let qz = 4usize;
        assert_eq!(total, n + 2 * qz, "QR should include a 4-module quiet zone at 120x40");
        let rows = total.div_ceil(2);
        let mut painted = vec![vec![false; total]; rows * 2];
        for r in 0..rows {
            for x in 0..total {
                let (top, bottom) = qr_cell(x0 + x as u16, y0 + r as u16).expect("full QR row");
                painted[r * 2][x] = top;
                painted[r * 2 + 1][x] = bottom;
            }
        }
        for y in 0..qz {
            assert!(painted[y].iter().all(|&dark| !dark), "quiet zone should be light");
        }
        for y in 0..n {
            for x in 0..n {
                assert_eq!(painted[y + qz][x + qz], qr[y][x], "QR module mismatch at ({x},{y})");
            }
        }
    }

    #[test]
    fn totp_stale_local_secret_prompts_for_backup_and_backup_modal_works() {
        let (dir, mut app) = make_test_app();
        let secret_path = dir.path().join("totp.secret");

        // Vault belongs to secret1, but local totp.secret holds an unrelated secret2.
        let secret1 = totp::generate_secret();
        let now = totp::now_secs();
        let code1 = totp::code_for_secret(&secret1, now).unwrap();
        app.vault.init_totp_vault(&secret1, &code1, now).unwrap();
        app.vault.lock();

        let secret2 = totp::generate_secret();
        totp::save_local_secret(&secret_path, &secret2).unwrap();

        // F10 detects the mismatch and shows the Secret input field.
        app.handle_event(Event::Key(KeyEv { key: Key::F(10), mods: Default::default() }));
        assert!(matches!(
            &app.modal,
            Some(Modal::VaultTotpUnlock { need_secret: true, focus_secret: true, error: Some(_), .. })
        ));
        draw_frame(&mut app, 120, 35);

        // Pasting the otpauth:// URI extracts secret1 and unlocks with the 6-digit code.
        app.handle_event(Event::Paste(totp::otpauth_uri(&secret1)));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        app.handle_event(Event::Paste(code1));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none());
        assert!(app.vault.is_unlocked());
        assert_eq!(app.vault.local_totp_secret().as_deref(), Some(secret1.as_str()));

        // Secret Manager [t] opens the TOTP Backup modal for linking another PC.
        app.handle_event(Event::Key(KeyEv { key: Key::Char('k'), mods: Default::default() }));
        assert!(matches!(app.modal, Some(Modal::SecretManager { .. })));
        draw_frame(&mut app, 120, 35);
        app.handle_event(Event::Key(KeyEv { key: Key::Char('t'), mods: Default::default() }));
        assert!(matches!(&app.modal, Some(Modal::VaultTotpBackup { secret, .. }) if secret == &secret1));
        draw_frame(&mut app, 120, 35);
    }

    #[test]
    fn host_editor_encrypts_password_and_key_to_vault_and_migrates_local_keys() {
        let (dir, mut app) = make_test_app();
        let key_file = dir.path().join("deploy_ed25519");
        std::fs::write(&key_file, "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----").unwrap();

        // 1. Add host with Vault Password (auth_idx = 4) while vault is locked -> triggers TOTP setup, then saves!
        let mut form = HostForm::new_empty();
        form.name = "app-pass".into();
        form.host = "10.1.1.1".into();
        form.user = "ubuntu".into();
        form.auth_idx = 4;
        form.auth_value = "super-pw".into();
        app.modal = Some(Modal::HostEditor(form));
        app.handle_event(Event::Key(KeyEv {
            key: Key::Char('s'),
            mods: crate::input::Mods { ctrl: true, ..Default::default() },
        }));
        let secret = match &app.modal {
            Some(Modal::VaultTotpSetup { secret, .. }) => secret.clone(),
            _ => panic!("expected TOTP setup modal for locked vault host save"),
        };
        let code = totp::code_for_secret(&secret, totp::now_secs()).unwrap();
        app.handle_event(Event::Paste(code));
        app.handle_event(Event::Key(KeyEv { key: Key::Enter, mods: Default::default() }));
        assert!(app.modal.is_none());
        assert!(app.vault.is_unlocked());
        let h_pass = app.vault.hosts.iter().find(|h| h.id == "app-pass").expect("host saved");
        let AuthMethod::Secret { secret_id } = h_pass.auth.clone() else {
            panic!("expected encrypted secret auth, got {:?}", h_pass.auth);
        };
        assert_eq!(app.vault.load_secret(&secret_id).unwrap().secret, "super-pw");

        // 2. Add host with Vault Key (auth_idx = 5) pointing to a key file -> encrypts PEM + passphrase!
        let mut form2 = HostForm::new_empty();
        form2.name = "app-key".into();
        form2.host = "10.1.1.2".into();
        form2.user = "deploy".into();
        form2.auth_idx = 5;
        form2.auth_value = key_file.to_string_lossy().to_string();
        form2.key_passphrase = "kpass".into();
        app.modal = Some(Modal::HostEditor(form2));
        app.handle_event(Event::Key(KeyEv {
            key: Key::Char('s'),
            mods: crate::input::Mods { ctrl: true, ..Default::default() },
        }));
        assert!(app.modal.is_none());
        let h_key = app.vault.hosts.iter().find(|h| h.id == "app-key").expect("key host saved");
        let AuthMethod::Secret { secret_id: k_sid } = h_key.auth.clone() else {
            panic!("expected encrypted secret auth, got {:?}", h_key.auth);
        };
        let dec = app.vault.load_secret(&k_sid).unwrap();
        assert!(dec.secret.contains("TESTKEY"));
        assert_eq!(dec.passphrase.as_deref(), Some("kpass"));

        // 3. Migrate a host using AuthMethod::KeyFile into the encrypted vault via SecretManager [s].
        let mut legacy_host = Host {
            id: "legacy-local".into(),
            name: "Legacy Local".into(),
            host: "10.1.1.3".into(),
            user: "admin".into(),
            auth: AuthMethod::KeyFile { path: key_file.to_string_lossy().to_string() },
            ..Host::default()
        };
        app.vault.save_host(&mut legacy_host).unwrap();
        app.modal = Some(Modal::SecretManager { selected: 0, creating: None });
        app.handle_event(Event::Key(KeyEv { key: Key::Char('s'), mods: Default::default() }));
        let migrated = app.vault.hosts.iter().find(|h| h.id == "legacy-local").unwrap();
        assert!(matches!(&migrated.auth, AuthMethod::Secret { secret_id } if secret_id == "legacy-local-key"));
        assert!(app.vault.load_secret("legacy-local-key").unwrap().secret.contains("TESTKEY"));
    }
}
