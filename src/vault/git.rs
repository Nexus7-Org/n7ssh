use anyhow::{Context, Result, bail};
use std::path::Path;
use crate::vault::store::{TOTP_ENC_FILE, TOTP_SYNC_FILE};
use tokio::process::Command;

/// A `git` command with piped output. On Windows the GUI has no console,
/// so CREATE_NO_WINDOW keeps child git processes from flashing one.
fn git_command() -> Command {
    let mut cmd = Command::new("git");
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitState {
    NotInitialized,
    NoRemote { dirty: usize },
    Synced,
    Dirty(usize),
    Ahead(usize),
    Behind(usize),
    Diverged { ahead: usize, behind: usize },
    Conflict(Vec<String>),
    Syncing,
    Error(String),
}

impl GitState {
    pub fn badge(&self) -> String {
        match self {
            Self::NotInitialized => "GIT: INIT".into(),
            Self::NoRemote { dirty: 0 } => "GIT: LOCAL".into(),
            Self::NoRemote { dirty } => format!("GIT: LOCAL +{dirty}"),
            Self::Synced => "GIT: SYNCED".into(),
            Self::Dirty(n) => format!("GIT: DIRTY +{n}"),
            Self::Ahead(n) => format!("GIT: AHEAD +{n}"),
            Self::Behind(n) => format!("GIT: BEHIND -{n}"),
            Self::Diverged { ahead, behind } => format!("GIT: +{ahead}/-{behind}"),
            Self::Conflict(files) => format!("GIT: CONFLICT({})", files.len()),
            Self::Syncing => "GIT: SYNCING...".into(),
            Self::Error(_) => "GIT: ERR".into(),
        }
    }
}

/// Marker file placed at the repo root so n7ssh can recognise its own vault
/// repositories (and warn before connecting to arbitrary repos).
pub const MARKER_FILE: &str = ".n7ssh.json";

pub fn marker_contents() -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{{\n  \"tool\": \"n7ssh\",\n  \"kind\": \"vault\",\n  \"version\": 1,\n  \"created\": {ts}\n}}\n")
}

/// Writes the n7ssh marker file when missing. Returns true when it was written.
pub fn ensure_marker(repo: &Path) -> Result<bool> {
    let path = repo.join(MARKER_FILE);
    if path.exists() {
        return Ok(false);
    }
    std::fs::write(&path, marker_contents())?;
    Ok(true)
}

/// True when the repo root contains a valid n7ssh vault marker file.
pub fn has_n7ssh_marker(repo: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(repo.join(MARKER_FILE)) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("tool").and_then(|t| t.as_str()).map(str::to_string))
        .as_deref()
        == Some("n7ssh")
}

/// True when `dir` holds no host TOMLs, encrypted secrets, or custom themes.
pub fn dir_has_no_vault_data(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let no_ext_files = |sub: &str, ext: &str| {
        let p = dir.join(sub);
        !p.is_dir()
            || std::fs::read_dir(&p)
                .map(|mut rd| {
                    rd.all(|e| {
                        e.ok()
                            .is_none_or(|e| e.path().extension().is_none_or(|x| x != ext))
                    })
                })
                .unwrap_or(true)
    };
    let no_any_files = |sub: &str| {
        let p = dir.join(sub);
        !p.is_dir()
            || std::fs::read_dir(&p)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(true)
    };
    no_ext_files("hosts", "toml") && no_ext_files("secrets", "enc") && no_any_files("themes")
}

/// True when `dir` holds nothing but the empty vault skeleton directories
/// (hosts/secrets/themes), i.e. a fresh machine where cloning is safe.
pub fn dir_is_fresh_vault(dir: &Path) -> bool {
    if dir.join(".git").exists() || !dir.is_dir() {
        return false;
    }
    dir_has_no_vault_data(dir)
}

/// Removes the empty skeleton subdirectories so `git clone` (which demands an
/// empty target) can run. `remove_dir` refuses non-empty dirs, so vault data
/// can never be deleted by this.
pub fn clear_empty_skeleton(dir: &Path) {
    for sub in ["hosts", "secrets", "themes"] {
        let _ = std::fs::remove_dir(dir.join(sub));
    }
}

/// True when `auth_url` has at least one branch head (i.e. is non-empty).
pub async fn remote_has_commits(auth_url: &str) -> bool {
    let Ok(out) = git_command()
        .args(["ls-remote", "--heads", auth_url])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await
    else {
        return false;
    };
    out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
}

async fn has_commits(repo: &Path) -> bool {
    run_git(repo, &["rev-parse", "--verify", "HEAD"])
        .await
        .map(|(ok, _, _)| ok)
        .unwrap_or(false)
}

#[derive(Clone, Debug)]
pub enum ConnectOutcome {
    Cloned,
    Synced(SyncOutcome),
}

/// Connects `repo_dir` to `auth_url`: clones cleanly when `repo_dir` has no
/// local vault data/commits (replacing an unborn `.git` or empty `vault.toml`
/// when the remote is already populated), otherwise links the remote and syncs.
pub async fn connect_remote(repo_dir: &Path, auth_url: &str, commit_msg: &str) -> Result<ConnectOutcome> {
    std::fs::create_dir_all(repo_dir)?;
    let has_git = repo_dir.join(".git").exists();
    let git_unborn_local = !has_git || (!has_commits(repo_dir).await && !has_remote(repo_dir).await);
    let no_data = dir_has_no_vault_data(repo_dir);
    let has_local_header = repo_dir.join("vault.toml").is_file();

    if no_data && git_unborn_local {
        let remote_populated = remote_has_commits(auth_url).await;
        if !has_local_header || remote_populated {
            let marker_bak = std::fs::read(repo_dir.join(MARKER_FILE)).ok();
            let header_bak = if remote_populated {
                std::fs::read(repo_dir.join("vault.toml")).ok()
            } else {
                None
            };
            let totp_bak = if remote_populated {
                std::fs::read(repo_dir.join(TOTP_SYNC_FILE)).ok()
            } else {
                None
            };
            let totp_enc_bak = if remote_populated {
                std::fs::read(repo_dir.join(TOTP_ENC_FILE)).ok()
            } else {
                None
            };
            clear_empty_skeleton(repo_dir);
            let _ = std::fs::remove_file(repo_dir.join(MARKER_FILE));
            if remote_populated {
                let _ = std::fs::remove_file(repo_dir.join("vault.toml"));
                let _ = std::fs::remove_file(repo_dir.join(TOTP_SYNC_FILE));
                let _ = std::fs::remove_file(repo_dir.join(TOTP_ENC_FILE));
            }
            if has_git {
                let _ = std::fs::remove_dir_all(repo_dir.join(".git"));
            }
            if std::fs::read_dir(repo_dir).map(|mut r| r.next().is_none()).unwrap_or(false) {
                match clone_into(repo_dir, auth_url).await {
                    Ok(()) => return Ok(ConnectOutcome::Cloned),
                    Err(e) => {
                        if let Some(m) = marker_bak {
                            let _ = std::fs::write(repo_dir.join(MARKER_FILE), m);
                        }
                        if let Some(h) = header_bak {
                            let _ = std::fs::write(repo_dir.join("vault.toml"), h);
                        }
                        if let Some(t) = totp_bak {
                            let _ = std::fs::write(repo_dir.join(TOTP_SYNC_FILE), t);
                        }
                        if let Some(t) = totp_enc_bak {
                            let _ = std::fs::write(repo_dir.join(TOTP_ENC_FILE), t);
                        }
                        return Err(e);
                    }
                }
            }
            // Fall through if user placed extra unrelated files in repo_dir.
            if let Some(m) = marker_bak {
                let _ = std::fs::write(repo_dir.join(MARKER_FILE), m);
            }
            if let Some(h) = header_bak {
                let _ = std::fs::write(repo_dir.join("vault.toml"), h);
            }
            if let Some(t) = totp_bak {
                let _ = std::fs::write(repo_dir.join(TOTP_SYNC_FILE), t);
            }
            if let Some(t) = totp_enc_bak {
                let _ = std::fs::write(repo_dir.join(TOTP_ENC_FILE), t);
            }
        }
    }

    if !repo_dir.join(".git").exists() {
        init_repo(repo_dir, None).await?;
    }
    set_remote(repo_dir, auth_url).await?;
    let outcome = sync(repo_dir, commit_msg).await?;
    Ok(ConnectOutcome::Synced(outcome))
}

/// Clones `auth_url` into an (emptied) `dir`. On failure any `.git` left
/// behind by the aborted clone is removed so a retry starts clean.
pub async fn clone_into(dir: &Path, auth_url: &str) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let out = git_command()
        .args(["clone", auth_url])
        .arg(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await
        .context("git clone failed")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let git_dir = dir.join(".git");
        if git_dir.exists() {
            let _ = std::fs::remove_dir_all(&git_dir);
        }
        bail!("git clone failed: {stderr}");
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoice {
    KeepLocal,
    TakeRemote,
}

#[derive(Clone, Debug)]
pub enum SyncOutcome {
    Synced(String),
    LocalCommitted(String),
    Conflicts(Vec<String>),
}

async fn run_git(repo: &Path, args: &[&str]) -> Result<(bool, String, String)> {
    let out = git_command()
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await
        .context("failed to execute git binary")?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Ok((out.status.success(), stdout, stderr))
}

pub async fn init_repo(repo: &Path, remote: Option<&str>) -> Result<()> {
    std::fs::create_dir_all(repo)?;
    if !repo.join(".git").exists() {
        if let Some(url) = remote.filter(|u| !u.trim().is_empty())
            && dir_is_fresh_vault(repo)
            && !repo.join("vault.toml").exists()
        {
            clear_empty_skeleton(repo);
            let _ = std::fs::remove_file(repo.join(MARKER_FILE));
            if std::fs::read_dir(repo)?.next().is_none() && clone_into(repo, url).await.is_ok() {
                return Ok(());
            }
        }
        // Stamp the marker before the slower git init subprocesses so a fresh
        // repo is recognisable as an n7ssh vault as early as possible.
        ensure_marker(repo)?;
        let (ok, _, err) = run_git(repo, &["init", "-b", "main"]).await?;
        if !ok {
            let (ok2, _, err2) = run_git(repo, &["init"]).await?;
            if !ok2 {
                bail!("git init failed: {err} / {err2}");
            }
        }
        ensure_local_identity(repo).await?;
    }
    ensure_marker(repo)?;
    if let Some(url) = remote.filter(|u| !u.trim().is_empty()) {
        set_remote(repo, url).await?;
    }
    Ok(())
}

async fn ensure_local_identity(repo: &Path) -> Result<()> {
    let (ok_n, name, _) = run_git(repo, &["config", "user.name"]).await?;
    if !ok_n || name.is_empty() {
        let _ = run_git(repo, &["config", "user.name", "n7ssh"]).await;
    }
    let (ok_e, email, _) = run_git(repo, &["config", "user.email"]).await?;
    if !ok_e || email.is_empty() {
        let _ = run_git(repo, &["config", "user.email", "n7ssh@localhost"]).await;
    }
    Ok(())
}

pub async fn set_remote(repo: &Path, url: &str) -> Result<()> {
    let (has, _, _) = run_git(repo, &["remote", "get-url", "origin"]).await?;
    let args = if has {
        ["remote", "set-url", "origin", url]
    } else {
        ["remote", "add", "origin", url]
    };
    let (ok, _, err) = run_git(repo, &args).await?;
    if !ok {
        bail!("failed to configure git origin: {err}");
    }
    Ok(())
}

pub async fn has_remote(repo: &Path) -> bool {
    run_git(repo, &["remote", "get-url", "origin"])
        .await
        .map(|(ok, out, _)| ok && !out.is_empty())
        .unwrap_or(false)
}

pub async fn conflicted_files(repo: &Path) -> Vec<String> {
    match run_git(repo, &["diff", "--name-only", "--diff-filter=U"]).await {
        Ok((true, out, _)) if !out.is_empty() => out.lines().map(String::from).collect(),
        _ => vec![],
    }
}

pub async fn status(repo: &Path) -> GitState {
    if !repo.join(".git").exists() {
        return GitState::NotInitialized;
    }
    let conflicts = conflicted_files(repo).await;
    if !conflicts.is_empty() {
        return GitState::Conflict(conflicts);
    }
    let dirty = match run_git(repo, &["status", "--porcelain"]).await {
        Ok((true, out, _)) => out.lines().filter(|l| !l.trim().is_empty()).count(),
        Ok((false, _, err)) => return GitState::Error(err),
        Err(e) => return GitState::Error(e.to_string()),
    };
    if !has_remote(repo).await {
        return GitState::NoRemote { dirty };
    }
    if dirty > 0 {
        return GitState::Dirty(dirty);
    }
    if let Ok((true, out, _)) = run_git(repo, &["rev-list", "--left-right", "--count", "HEAD...@{u}"]).await {
        let mut it = out.split_whitespace().filter_map(|s| s.parse::<usize>().ok());
        let (ahead, behind) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
        return match (ahead, behind) {
            (0, 0) => GitState::Synced,
            (a, 0) => GitState::Ahead(a),
            (0, b) => GitState::Behind(b),
            (a, b) => GitState::Diverged { ahead: a, behind: b },
        };
    }
    GitState::Synced
}

pub async fn commit_all(repo: &Path, message: &str) -> Result<bool> {
    ensure_local_identity(repo).await?;
    let (ok, _, err) = run_git(repo, &["add", "-A"]).await?;
    if !ok {
        bail!("git add failed: {err}");
    }
    let (clean, _, _) = run_git(repo, &["diff", "--cached", "--quiet"]).await?;
    if clean {
        return Ok(false);
    }
    let (ok, _, err) = run_git(repo, &["commit", "-m", message]).await?;
    if !ok {
        bail!("git commit failed: {err}");
    }
    Ok(true)
}

pub async fn sync(repo: &Path, commit_msg: &str) -> Result<SyncOutcome> {
    if !repo.join(".git").exists() {
        init_repo(repo, None).await?;
    }
    let existing_conflicts = conflicted_files(repo).await;
    if !existing_conflicts.is_empty() {
        return Ok(SyncOutcome::Conflicts(existing_conflicts));
    }
    // Older vault repos predate the marker file; stamp them on the next sync.
    ensure_marker(repo)?;
    let committed = commit_all(repo, commit_msg).await?;
    if !has_remote(repo).await {
        return Ok(SyncOutcome::LocalCommitted(if committed {
            "Committed locally (no remote configured)".into()
        } else {
            "Local repo clean (configure remote in Settings to push)".into()
        }));
    }

    let (ok, _, err) = run_git(repo, &["fetch", "origin"]).await?;
    if !ok {
        bail!("git fetch failed: {err}");
    }

    let (_, branch, _) = run_git(repo, &["rev-parse", "--abbrev-ref", "HEAD"]).await?;
    let branch = if branch.is_empty() || branch == "HEAD" { "main".to_string() } else { branch };
    let remote_ref = format!("origin/{branch}");
    let (has_remote_branch, _, _) = run_git(repo, &["rev-parse", "--verify", &remote_ref]).await?;

    if has_remote_branch {
        let (ok, _, err) = run_git(repo, &["rebase", &remote_ref]).await?;
        if !ok {
            let conflicts = conflicted_files(repo).await;
            if !conflicts.is_empty() {
                return Ok(SyncOutcome::Conflicts(conflicts));
            }
            let _ = run_git(repo, &["rebase", "--abort"]).await;
            bail!("git rebase failed: {err}");
        }
    }

    let (ok, _, err) = run_git(repo, &["push", "-u", "origin", &branch]).await?;
    if !ok {
        bail!("git push failed: {err}");
    }
    Ok(SyncOutcome::Synced(format!("Synced origin/{branch}")))
}

pub async fn resolve_conflict(repo: &Path, file: &str, choice: ConflictChoice) -> Result<Vec<String>> {
    // During rebase, --ours is the upstream (remote) commit and --theirs is the local commit being replayed.
    let flag = match choice {
        ConflictChoice::TakeRemote => "--ours",
        ConflictChoice::KeepLocal => "--theirs",
    };
    let (ok, _, err) = run_git(repo, &["checkout", flag, "--", file]).await?;
    if !ok {
        bail!("checkout {flag} failed for {file}: {err}");
    }
    let (ok, _, err) = run_git(repo, &["add", "--", file]).await?;
    if !ok {
        bail!("git add failed for {file}: {err}");
    }
    let remaining = conflicted_files(repo).await;
    if remaining.is_empty() {
        let out = git_command()
            .arg("-C")
            .arg(repo)
            .args(["rebase", "--continue"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_EDITOR", "true")
            .output()
            .await
            .context("git rebase --continue failed")?;
        if !out.status.success() {
            let more = conflicted_files(repo).await;
            if !more.is_empty() {
                return Ok(more);
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("git rebase --continue failed: {stderr}");
        }
        // Push after rebase finishes cleanly.
        let (_, branch, _) = run_git(repo, &["rev-parse", "--abbrev-ref", "HEAD"]).await?;
        let branch = if branch.is_empty() || branch == "HEAD" { "main".to_string() } else { branch };
        let _ = run_git(repo, &["push", "-u", "origin", &branch]).await;
    }
    Ok(remaining)
}

pub async fn abort_rebase(repo: &Path) -> Result<()> {
    let _ = run_git(repo, &["rebase", "--abort"]).await?;
    Ok(())
}

pub async fn diff_conflict(repo: &Path, file: &str) -> String {
    match run_git(repo, &["diff", "--", file]).await {
        Ok((_, out, _)) if !out.is_empty() => out,
        _ => std::fs::read_to_string(repo.join(file)).unwrap_or_else(|_| "(unable to read file)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::store::{AuthMethod, Host, VaultStore};

    #[tokio::test]
    async fn init_repo_writes_n7ssh_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("vault");
        init_repo(&repo, None).await.unwrap();
        assert!(has_n7ssh_marker(&repo), "fresh repo must carry the n7ssh marker");
        // Marker file lands in the first sync commit.
        let out = sync(&repo, "init").await.unwrap();
        assert!(matches!(out, SyncOutcome::LocalCommitted(_)));
        let (ok, log, _) = run_git(&repo, &["ls-files"]).await.unwrap();
        assert!(ok);
        assert!(log.lines().any(|l| l == MARKER_FILE), "marker must be committed, got: {log}");
    }

    #[test]
    fn fresh_vault_dir_detection_ignores_empty_skeleton() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("repo");
        let store = VaultStore::new(dir.clone());
        store.ensure_dirs().unwrap();
        assert!(dir_is_fresh_vault(&dir), "empty skeleton should count as fresh");
        clear_empty_skeleton(&dir);
        // Skeleton dirs removed; recreating content makes it non-fresh.
        store.ensure_dirs().unwrap();
        std::fs::write(dir.join("hosts").join("web.toml"), "id = 'web'").unwrap();
        assert!(!dir_is_fresh_vault(&dir));
        std::fs::remove_file(dir.join("hosts").join("web.toml")).unwrap();
        std::fs::write(dir.join("secrets").join("k.enc"), "{}").unwrap();
        assert!(!dir_is_fresh_vault(&dir), "encrypted secrets make it non-fresh");
    }

    #[test]
    fn marker_roundtrip_and_foreign_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("r");
        std::fs::create_dir_all(&repo).unwrap();
        assert!(!has_n7ssh_marker(&repo));
        assert!(ensure_marker(&repo).unwrap());
        assert!(has_n7ssh_marker(&repo));
        assert!(!ensure_marker(&repo).unwrap(), "second write is a no-op");
        std::fs::write(repo.join(MARKER_FILE), r#"{"tool":"other","version":1}"#).unwrap();
        assert!(!has_n7ssh_marker(&repo), "foreign marker must be rejected");
    }

    #[tokio::test]
    async fn second_machine_clone_picks_up_marker_and_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("remote.git");
        std::fs::create_dir_all(&bare).unwrap();
        let ok = git_command()
            .args(["init", "--bare", "-b", "main"])
            .arg(&bare)
            .status()
            .await
            .unwrap()
            .success();
        assert!(ok);

        // First machine creates an n7ssh repo with a host and syncs it.
        let remote_url = bare.to_string_lossy().to_string();
        let c1 = tmp.path().join("client1");
        init_repo(&c1, Some(&remote_url)).await.unwrap();
        let s1 = VaultStore::new(c1.clone());
        let mut h1 = Host {
            id: "web-01".into(),
            name: "Web 01".into(),
            group: "prod".into(),
            host: "10.0.0.1".into(),
            user: "ubuntu".into(),
            auth: AuthMethod::Agent,
            ..Host::default()
        };
        s1.save_host(&mut h1).unwrap();
        let out = sync(&c1, "host: add web-01").await.unwrap();
        assert!(matches!(out, SyncOutcome::Synced(_)));
        assert!(has_n7ssh_marker(&c1));

        // Second machine: fresh vault skeleton only -> clone path.
        let c2 = tmp.path().join("client2");
        let s2 = VaultStore::new(c2.clone());
        s2.ensure_dirs().unwrap();
        assert!(dir_is_fresh_vault(&c2));
        clear_empty_skeleton(&c2);
        clone_into(&c2, &remote_url).await.unwrap();
        assert!(has_n7ssh_marker(&c2), "cloned repo must verify via n7ssh marker");
        let hosts = VaultStore::new(c2.clone()).list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].id, "web-01");
    }

    #[tokio::test]
    async fn two_clients_sync_and_resolve_conflict_via_bare_git_remote() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("remote.git");
        std::fs::create_dir_all(&bare).unwrap();
        let ok = git_command()
            .args(["init", "--bare", "-b", "main"])
            .arg(&bare)
            .status()
            .await
            .unwrap()
            .success();
        assert!(ok);

        let remote_url = bare.to_string_lossy().to_string();
        let c1 = tmp.path().join("client1");
        let c2 = tmp.path().join("client2");

        init_repo(&c1, Some(&remote_url)).await.unwrap();
        let s1 = VaultStore::new(c1.clone());
        let mut h1 = Host {
            id: "web-01".into(),
            name: "Web 01".into(),
            group: "prod".into(),
            host: "10.0.0.1".into(),
            user: "ubuntu".into(),
            auth: AuthMethod::Agent,
            ..Host::default()
        };
        s1.save_host(&mut h1).unwrap();
        let out = sync(&c1, "host: add web-01").await.unwrap();
        assert!(matches!(out, SyncOutcome::Synced(_)));

        // Second client clones from remote and adds a different host -> zero conflicts!
        init_repo(&c2, Some(&remote_url)).await.unwrap();
        let s2 = VaultStore::new(c2.clone());
        assert_eq!(s2.list_hosts().unwrap().len(), 1);
        let mut h2 = Host {
            id: "db-01".into(),
            name: "DB 01".into(),
            group: "prod".into(),
            host: "10.0.0.2".into(),
            user: "postgres".into(),
            ..Host::default()
        };
        s2.save_host(&mut h2).unwrap();
        assert!(matches!(sync(&c2, "host: add db-01").await.unwrap(), SyncOutcome::Synced(_)));

        // Client 1 pulls db-01 cleanly.
        assert!(matches!(sync(&c1, "sync").await.unwrap(), SyncOutcome::Synced(_)));
        assert_eq!(s1.list_hosts().unwrap().len(), 2);

        // Now create a real conflict on hosts/web-01.toml between c1 and c2.
        h1.port = 2222;
        s1.save_host(&mut h1).unwrap();
        assert!(matches!(sync(&c1, "host: port 2222").await.unwrap(), SyncOutcome::Synced(_)));

        let mut h1_c2 = s2.list_hosts().unwrap().into_iter().find(|h| h.id == "web-01").unwrap();
        h1_c2.port = 2200;
        s2.save_host(&mut h1_c2).unwrap();
        let res = sync(&c2, "host: port 2200").await.unwrap();
        let SyncOutcome::Conflicts(files) = res else {
            panic!("expected conflict, got {res:?}");
        };
        assert!(files.iter().any(|f| f.ends_with("web-01.toml")));

        // Resolve by keeping local (2200) and verify push succeeds.
        let left = resolve_conflict(&c2, &files[0], ConflictChoice::KeepLocal).await.unwrap();
        assert!(left.is_empty());
        let resolved = s2.list_hosts().unwrap().into_iter().find(|h| h.id == "web-01").unwrap();
        assert_eq!(resolved.port, 2200);
    }

    #[tokio::test]
    async fn second_machine_with_unborn_git_and_empty_vault_clones_and_unlocks_synced_secrets() {
        use crate::vault::{
            VaultManager,
            crypto::{SecretKind, SecretPayload},
            totp,
        };

        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("remote.git");
        std::fs::create_dir_all(&bare).unwrap();
        let ok = git_command()
            .args(["init", "--bare", "-b", "main"])
            .arg(&bare)
            .status()
            .await
            .unwrap()
            .success();
        assert!(ok);
        let remote_url = bare.to_string_lossy().to_string();

        // PC1: create TOTP vault, encrypted password + private key secrets, and a host, then sync.
        let c1 = tmp.path().join("pc1");
        let s1_path = tmp.path().join("pc1.totp");
        let mut vm1 = VaultManager::open_with_totp_path(c1.clone(), s1_path).unwrap();
        let secret = totp::generate_secret();
        let now = totp::now_secs();
        let code = totp::code_for_secret(&secret, now).unwrap();
        vm1.init_totp_vault(&secret, &code, now).unwrap();
        vm1.save_secret(
            "prod-pass",
            &SecretPayload {
                kind: SecretKind::Password,
                label: "Prod Password".into(),
                secret: "hunter2-sync".into(),
                passphrase: None,
            },
        )
        .unwrap();
        vm1.save_secret(
            "prod-key",
            &SecretPayload {
                kind: SecretKind::PrivateKey,
                label: "Prod Key".into(),
                secret: "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNCED-KEY\n-----END OPENSSH PRIVATE KEY-----".into(),
                passphrase: Some("keypass".into()),
            },
        )
        .unwrap();
        let mut h = Host {
            id: "prod-1".into(),
            name: "Prod 1".into(),
            host: "10.0.0.10".into(),
            auth: AuthMethod::Secret { secret_id: "prod-key".into() },
            ..Host::default()
        };
        vm1.save_host(&mut h).unwrap();

        let out = connect_remote(&c1, &remote_url, "pc1: initial push").await.unwrap();
        assert!(matches!(out, ConnectOutcome::Synced(SyncOutcome::Synced(_))));

        // PC2: simulate an existing unborn `.git` + `.n7ssh.json` + empty accidental `vault.toml` (0 hosts, 0 secrets).
        let c2 = tmp.path().join("pc2");
        let s2_path = tmp.path().join("pc2.totp");
        let mut vm2 = VaultManager::open_with_totp_path(c2.clone(), s2_path.clone()).unwrap();
        let other = totp::generate_secret();
        let other_code = totp::code_for_secret(&other, now).unwrap();
        vm2.init_totp_vault(&other, &other_code, now).unwrap();
        init_repo(&c2, None).await.unwrap();

        // Connecting PC2 to PC1's populated remote must clone cleanly without conflicts!
        let out2 = connect_remote(&c2, &remote_url, "pc2: connect").await.unwrap();
        assert!(matches!(out2, ConnectOutcome::Cloned), "expected clean clone, got {out2:?}");

        // PC2 detects that its old local TOTP secret doesn't match the cloned vault, and unlocks with PC1's otpauth URI!
        let mut vm2 = VaultManager::open_with_totp_path(c2.clone(), s2_path).unwrap();
        assert_eq!(vm2.local_totp_matches_vault(), Some(false));
        let uri = totp::otpauth_uri(&secret);
        vm2.unlock_with_totp(Some(&uri), &code, now).unwrap();
        assert_eq!(vm2.hosts.len(), 1);
        assert_eq!(vm2.load_secret("prod-pass").unwrap().secret, "hunter2-sync");
        let key = vm2.load_secret("prod-key").unwrap();
        assert!(key.secret.contains("SYNCED-KEY"));
        assert_eq!(key.passphrase.as_deref(), Some("keypass"));
    }
}
