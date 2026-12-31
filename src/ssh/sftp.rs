//! Multiplexed SFTP subsystem worker running over the same russh connection as the shell.
use crate::render::Waker;
use anyhow::Result;
use russh_sftp::{
    client::SftpSession,
    protocol::{FileAttributes, FileType, OpenFlags},
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

const CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_QUICK_EDIT_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct RemoteEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    #[allow(dead_code)]
    pub mtime: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDir {
    Upload,
    Download,
}

#[derive(Clone, Debug)]
pub struct TransferProgress {
    #[allow(dead_code)]
    pub id: u64,
    pub dir: TransferDir,
    pub name: String,
    pub done: u64,
    pub total: u64,
    pub bytes_per_sec: u64,
    pub finished: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum SftpCmd {
    List(String),
    Mkdir(String),
    EnsureDir(String),
    Rename { old: String, new: String },
    Delete { path: String, is_dir: bool },
    Chmod { path: String, mode: u32 },
    Upload { id: u64, local: PathBuf, remote: String, cancel: Arc<AtomicBool> },
    Download { id: u64, remote: String, local: PathBuf, cancel: Arc<AtomicBool> },
    ReadText { remote: String },
    WriteText { remote: String, content: String },
}

#[derive(Clone, Debug)]
pub enum SftpEvent {
    Listed { path: String, entries: Vec<RemoteEntry> },
    Message(String),
    Error(String),
    Transfer(TransferProgress),
    TextLoaded { remote: String, content: String },
    TextSaved { remote: String },
}

pub fn join_remote(dir: &str, name: &str) -> String {
    if name.starts_with('/') {
        return name.to_string();
    }
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

pub fn parent_remote(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".into();
    }
    match trimmed.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => trimmed[..i].to_string(),
    }
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes}B")
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}

pub async fn run_sftp_worker(
    sftp: Arc<SftpSession>,
    initial_dir: Option<String>,
    mut rx: mpsc::UnboundedReceiver<SftpCmd>,
    tx: mpsc::UnboundedSender<SftpEvent>,
    waker: Waker,
) {
    let send = |ev: SftpEvent| {
        let _ = tx.send(ev);
        waker();
    };

    // Resolve initial directory (explicit default or remote home `.`)
    let start = match initial_dir {
        Some(d) if !d.is_empty() => sftp.canonicalize(d.clone()).await.unwrap_or(d),
        _ => sftp.canonicalize(".").await.unwrap_or_else(|_| "/".into()),
    };
    match list_dir(&sftp, &start).await {
        Ok((path, entries)) => send(SftpEvent::Listed { path, entries }),
        Err(e) => send(SftpEvent::Error(format!("SFTP list failed: {e}"))),
    }

    while let Some(cmd) = rx.recv().await {
        match cmd {
            SftpCmd::List(path) => match list_dir(&sftp, &path).await {
                Ok((resolved, entries)) => send(SftpEvent::Listed { path: resolved, entries }),
                Err(e) => send(SftpEvent::Error(format!("List {path}: {e}"))),
            },
            SftpCmd::Mkdir(path) => match sftp.create_dir(&path).await {
                Ok(()) => {
                    send(SftpEvent::Message(format!("Created dir {path}")));
                    let parent = parent_remote(&path);
                    if let Ok((p, entries)) = list_dir(&sftp, &parent).await {
                        send(SftpEvent::Listed { path: p, entries });
                    }
                }
                Err(e) => send(SftpEvent::Error(format!("Mkdir {path}: {e}"))),
            },
            SftpCmd::EnsureDir(path) => {
                let _ = sftp.create_dir(&path).await;
            },
            SftpCmd::Rename { old, new } => match sftp.rename(&old, &new).await {
                Ok(()) => {
                    send(SftpEvent::Message(format!("Renamed to {new}")));
                    let parent = parent_remote(&new);
                    if let Ok((p, entries)) = list_dir(&sftp, &parent).await {
                        send(SftpEvent::Listed { path: p, entries });
                    }
                }
                Err(e) => send(SftpEvent::Error(format!("Rename failed: {e}"))),
            },
            SftpCmd::Delete { path, is_dir } => {
                let res = if is_dir {
                    sftp.remove_dir(&path).await
                } else {
                    sftp.remove_file(&path).await
                };
                match res {
                    Ok(()) => {
                        send(SftpEvent::Message(format!("Deleted {path}")));
                        let parent = parent_remote(&path);
                        if let Ok((p, entries)) = list_dir(&sftp, &parent).await {
                            send(SftpEvent::Listed { path: p, entries });
                        }
                    }
                    Err(e) => send(SftpEvent::Error(format!("Delete {path}: {e}"))),
                }
            }
            SftpCmd::Chmod { path, mode } => {
                let mut attrs = FileAttributes::empty();
                attrs.permissions = Some(mode);
                match sftp.set_metadata(&path, attrs).await {
                    Ok(()) => {
                        send(SftpEvent::Message(format!("chmod {mode:o} {path}")));
                        let parent = parent_remote(&path);
                        if let Ok((p, entries)) = list_dir(&sftp, &parent).await {
                            send(SftpEvent::Listed { path: p, entries });
                        }
                    }
                    Err(e) => send(SftpEvent::Error(format!("Chmod failed: {e}"))),
                }
            }
            SftpCmd::ReadText { remote } => {
                match read_small_text(&sftp, &remote).await {
                    Ok(content) => send(SftpEvent::TextLoaded { remote, content }),
                    Err(e) => send(SftpEvent::Error(format!("Open {remote}: {e}"))),
                }
            }
            SftpCmd::WriteText { remote, content } => {
                match write_small_text(&sftp, &remote, content.as_bytes()).await {
                    Ok(()) => {
                        send(SftpEvent::TextSaved { remote: remote.clone() });
                        let parent = parent_remote(&remote);
                        if let Ok((p, entries)) = list_dir(&sftp, &parent).await {
                            send(SftpEvent::Listed { path: p, entries });
                        }
                    }
                    Err(e) => send(SftpEvent::Error(format!("Save {remote}: {e}"))),
                }
            }
            SftpCmd::Upload { id, local, remote, cancel } => {
                let sftp_c = sftp.clone();
                let tx_c = tx.clone();
                let waker_c = waker.clone();
                tokio::spawn(async move {
                    let name = local
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file")
                        .to_string();
                    let res = stream_upload(&sftp_c, id, &name, &local, &remote, cancel, &tx_c, &waker_c).await;
                    if let Err(e) = res {
                        let _ = tx_c.send(SftpEvent::Transfer(TransferProgress {
                            id,
                            dir: TransferDir::Upload,
                            name,
                            done: 0,
                            total: 0,
                            bytes_per_sec: 0,
                            finished: true,
                            error: Some(e.to_string()),
                        }));
                        waker_c();
                    } else {
                        let parent = parent_remote(&remote);
                        if let Ok((p, entries)) = list_dir(&sftp_c, &parent).await {
                            let _ = tx_c.send(SftpEvent::Listed { path: p, entries });
                            waker_c();
                        }
                    }
                });
            }
            SftpCmd::Download { id, remote, local, cancel } => {
                let sftp_c = sftp.clone();
                let tx_c = tx.clone();
                let waker_c = waker.clone();
                tokio::spawn(async move {
                    let name = remote.rsplit('/').next().unwrap_or("file").to_string();
                    let res = stream_download(&sftp_c, id, &name, &remote, &local, cancel, &tx_c, &waker_c).await;
                    if let Err(e) = res {
                        let _ = tx_c.send(SftpEvent::Transfer(TransferProgress {
                            id,
                            dir: TransferDir::Download,
                            name,
                            done: 0,
                            total: 0,
                            bytes_per_sec: 0,
                            finished: true,
                            error: Some(e.to_string()),
                        }));
                        waker_c();
                    }
                });
            }
        }
    }
}

async fn list_dir(sftp: &SftpSession, path: &str) -> Result<(String, Vec<RemoteEntry>)> {
    let resolved = sftp.canonicalize(path).await.unwrap_or_else(|_| path.to_string());
    let rd = sftp.read_dir(&resolved).await?;
    let mut entries: Vec<RemoteEntry> = rd
        .map(|e| {
            let meta = e.metadata();
            let ft = e.file_type();
            RemoteEntry {
                name: e.file_name(),
                path: e.path(),
                is_dir: ft == FileType::Dir,
                is_symlink: ft == FileType::Symlink,
                size: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0),
                mtime: meta.mtime.unwrap_or(0),
            }
        })
        .collect();
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok((resolved, entries))
}

async fn read_small_text(sftp: &SftpSession, remote: &str) -> Result<String> {
    let meta = sftp.metadata(remote).await?;
    let size = meta.size.unwrap_or(0) as usize;
    if size > MAX_QUICK_EDIT_BYTES {
        anyhow::bail!("file too large for quick editor ({} > 512 KB); download instead", format_size(size as u64));
    }
    let bytes = sftp.read(remote).await?;
    Ok(String::from_utf8(bytes)?)
}

async fn write_small_text(sftp: &SftpSession, remote: &str, data: &[u8]) -> Result<()> {
    let mut file = sftp
        .open_with_flags(
            remote,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await?;
    file.write_all(data).await?;
    file.flush().await?;
    let _ = file.close().await;
    Ok(())
}

async fn stream_upload(
    sftp: &SftpSession,
    id: u64,
    name: &str,
    local: &PathBuf,
    remote: &str,
    cancel: Arc<AtomicBool>,
    tx: &mpsc::UnboundedSender<SftpEvent>,
    waker: &Waker,
) -> Result<()> {
    let meta = tokio::fs::metadata(local).await?;
    let total = meta.len();
    let mut src = tokio::fs::File::open(local).await?;
    let mut dst = sftp
        .open_with_flags(
            remote,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut done = 0u64;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = dst.close().await;
            let _ = sftp.remove_file(remote).await;
            anyhow::bail!("cancelled");
        }
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).await?;
        done += n as u64;
        if last_emit.elapsed().as_millis() >= 80 || done == total {
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let _ = tx.send(SftpEvent::Transfer(TransferProgress {
                id,
                dir: TransferDir::Upload,
                name: name.to_string(),
                done,
                total,
                bytes_per_sec: (done as f64 / secs) as u64,
                finished: false,
                error: None,
            }));
            waker();
            last_emit = Instant::now();
        }
    }
    dst.flush().await?;
    let _ = dst.close().await;
    let secs = started.elapsed().as_secs_f64().max(0.001);
    let _ = tx.send(SftpEvent::Transfer(TransferProgress {
        id,
        dir: TransferDir::Upload,
        name: name.to_string(),
        done,
        total,
        bytes_per_sec: (done as f64 / secs) as u64,
        finished: true,
        error: None,
    }));
    waker();
    Ok(())
}

async fn stream_download(
    sftp: &SftpSession,
    id: u64,
    name: &str,
    remote: &str,
    local: &PathBuf,
    cancel: Arc<AtomicBool>,
    tx: &mpsc::UnboundedSender<SftpEvent>,
    waker: &Waker,
) -> Result<()> {
    let total = sftp.metadata(remote).await.ok().and_then(|m| m.size).unwrap_or(0);
    let mut src = sftp.open(remote).await?;
    if let Some(parent) = local.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut dst = tokio::fs::File::create(local).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut done = 0u64;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        if cancel.load(Ordering::Relaxed) {
            drop(dst);
            let _ = tokio::fs::remove_file(local).await;
            anyhow::bail!("cancelled");
        }
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).await?;
        done += n as u64;
        if last_emit.elapsed().as_millis() >= 80 || (total > 0 && done >= total) {
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let _ = tx.send(SftpEvent::Transfer(TransferProgress {
                id,
                dir: TransferDir::Download,
                name: name.to_string(),
                done,
                total: total.max(done),
                bytes_per_sec: (done as f64 / secs) as u64,
                finished: false,
                error: None,
            }));
            waker();
            last_emit = Instant::now();
        }
    }
    dst.flush().await?;
    let secs = started.elapsed().as_secs_f64().max(0.001);
    let _ = tx.send(SftpEvent::Transfer(TransferProgress {
        id,
        dir: TransferDir::Download,
        name: name.to_string(),
        done,
        total: total.max(done),
        bytes_per_sec: (done as f64 / secs) as u64,
        finished: true,
        error: None,
    }));
    waker();
    Ok(())
}
