pub mod client;
pub mod sftp;
pub mod term;

use client::{ClientEvent, ConnectSpec, ShellCmd};
use sftp::{RemoteEntry, SftpCmd, TransferProgress};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};
use term::VteScreen;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionStatus {
    Connecting,
    Connected,
    Disconnected,
    Error,
}

pub struct SftpState {
    pub tx: Option<mpsc::UnboundedSender<SftpCmd>>,
    pub remote_dir: String,
    pub remote_entries: Vec<RemoteEntry>,
    pub remote_selected: usize,
    pub remote_filter: String,
    pub show_hidden: bool,
    pub follow_cwd: bool,
    pub active_transfer: Option<TransferProgress>,
    pub active_cancel: Option<Arc<AtomicBool>>,
    pub pending_uploads: VecDeque<PendingUploadOp>,
    pub last_status: String,
}

#[derive(Clone, Debug)]
pub enum PendingUploadOp {
    EnsureDir { rel_remote: String },
    Upload { local: PathBuf, rel_remote: String },
}

#[derive(Clone, Debug)]
pub struct LocalEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

pub fn list_local_dir(dir: &std::path::Path, show_hidden: bool) -> Vec<LocalEntry> {
    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            let path = e.path();
            let meta = e.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let size = meta.as_ref().map_or(0, |m| m.len());
            items.push(LocalEntry { name, path, is_dir, size });
        }
    }
    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
}

impl SftpState {
    pub fn new(follow_cwd: bool) -> Self {
        Self {
            tx: None,
            remote_dir: ".".into(),
            remote_entries: vec![],
            remote_selected: 0,
            remote_filter: String::new(),
            show_hidden: false,
            follow_cwd,
            active_transfer: None,
            active_cancel: None,
            pending_uploads: VecDeque::new(),
            last_status: String::new(),
        }
    }

    pub fn visible_remote(&self) -> Vec<&RemoteEntry> {
        let q = self.remote_filter.to_lowercase();
        self.remote_entries
            .iter()
            .filter(|e| self.show_hidden || !e.name.starts_with('.'))
            .filter(|e| q.is_empty() || e.name.to_lowercase().contains(&q))
            .collect()
    }

    pub fn send(&self, cmd: SftpCmd) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(cmd);
        }
    }
}

pub struct SessionTab {
    pub id: u64,
    pub host_id: String,
    pub title: String,
    pub status: SessionStatus,
    pub spec: ConnectSpec,
    pub screen: VteScreen,
    pub shell_tx: mpsc::UnboundedSender<ShellCmd>,
    pub sftp: SftpState,
}

impl SessionTab {
    pub fn send_bytes(&self, bytes: Vec<u8>) {
        self.screen.scroll_bottom();
        let _ = self.shell_tx.send(ShellCmd::Data(bytes));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        if self.screen.resize(cols, rows) {
            let _ = self.shell_tx.send(ShellCmd::Resize { cols, rows });
        }
    }

    pub fn ensure_sftp(&self) {
        if self.sftp.tx.is_none() && self.status == SessionStatus::Connected {
            let _ = self.shell_tx.send(ShellCmd::OpenSftp);
        }
    }

    pub fn close(&self) {
        let _ = self.shell_tx.send(ShellCmd::Close);
    }
}

pub fn drain_client_events(rx: &mut mpsc::UnboundedReceiver<ClientEvent>) -> Vec<ClientEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}
