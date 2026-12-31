//! Pure-Rust SSH connection manager (russh): TOFU known_hosts, ProxyJump, auth chain,
//! and multiplexed PTY shell + SFTP subsystem on a single SSH session.
use crate::{
    render::Waker,
    ssh::{
        sftp::{SftpCmd, SftpEvent, run_sftp_worker},
        term::VteScreen,
    },
};
use anyhow::{Context, Result, bail};
use russh::{
    ChannelMsg, Disconnect,
    client::{self, KeyboardInteractiveAuthResponse},
    keys::{
        HashAlg, PrivateKeyWithHashAlg, PublicKey, agent::client::AgentClient, decode_secret_key,
        known_hosts::{check_known_hosts, learn_known_hosts},
        load_secret_key,
    },
};
use russh_sftp::client::SftpSession;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug)]
pub struct HostKeyPrompt {
    #[allow(dead_code)]
    pub tab_id: u64,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub changed: bool,
    pub line: Option<usize>,
}

pub struct HostKeyChallenge {
    pub prompt: HostKeyPrompt,
    pub reply: oneshot::Sender<bool>,
}

#[derive(Clone, Debug)]
pub struct InteractivePrompt {
    #[allow(dead_code)]
    pub tab_id: u64,
    pub title: String,
    pub prompt: String,
    pub masked: bool,
}

pub struct AuthChallenge {
    pub prompt: InteractivePrompt,
    pub reply: oneshot::Sender<Option<String>>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum ResolvedAuth {
    Agent,
    Password(String),
    PrivateKeyPem { pem: String, passphrase: Option<String> },
    KeyFile { path: String, passphrase: Option<String> },
    Prompt,
}

#[derive(Clone)]
pub struct ConnectSpec {
    pub host_id: String,
    pub host_name: String,
    pub addr: String,
    pub port: u16,
    pub user: String,
    pub auth: ResolvedAuth,
    pub sftp_default_dir: Option<String>,
    pub follow_cwd: bool,
    pub jump: Option<Box<ConnectSpec>>,
    pub known_hosts_override: Option<PathBuf>,
    pub trust_any_host_key_for_test: bool,
}

pub enum ShellCmd {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    OpenSftp,
    Close,
}

pub enum ClientEvent {
    Connected { tab_id: u64 },
    SftpReady { tab_id: u64, tx: mpsc::UnboundedSender<SftpCmd> },
    SftpEvent { tab_id: u64, ev: SftpEvent },
    CwdChanged { tab_id: u64, path: String },
    HostKey(HostKeyChallenge),
    AuthPrompt(AuthChallenge),
    Disconnected { tab_id: u64, reason: String },
    Error { tab_id: u64, error: String },
}

struct SshHandler {
    tab_id: u64,
    host: String,
    port: u16,
    known_hosts_override: Option<PathBuf>,
    trust_any_for_test: bool,
    ev_tx: mpsc::UnboundedSender<ClientEvent>,
    waker: Waker,
}

impl client::Handler for SshHandler {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, server_public_key: &PublicKey) -> Result<bool> {
        if self.trust_any_for_test {
            return Ok(true);
        }
        let check = match &self.known_hosts_override {
            Some(p) => russh::keys::check_known_hosts_path(&self.host, self.port, server_public_key, p),
            None => check_known_hosts(&self.host, self.port, server_public_key),
        };
        match check {
            Ok(true) => Ok(true),
            Ok(false) => {
                let accepted = self.ask_user(server_public_key, false, None).await?;
                if accepted {
                    let _ = match &self.known_hosts_override {
                        Some(p) => russh::keys::known_hosts::learn_known_hosts_path(
                            &self.host,
                            self.port,
                            server_public_key,
                            p,
                        ),
                        None => learn_known_hosts(&self.host, self.port, server_public_key),
                    };
                }
                Ok(accepted)
            }
            Err(russh::keys::Error::KeyChanged { line }) => {
                self.ask_user(server_public_key, true, Some(line)).await
            }
            Err(_) => {
                // e.g. ~/.ssh/known_hosts missing -> treat as new TOFU host
                let accepted = self.ask_user(server_public_key, false, None).await?;
                if accepted {
                    let _ = learn_known_hosts(&self.host, self.port, server_public_key);
                }
                Ok(accepted)
            }
        }
    }
}

impl SshHandler {
    async fn ask_user(&self, key: &PublicKey, changed: bool, line: Option<usize>) -> Result<bool> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let prompt = HostKeyPrompt {
            tab_id: self.tab_id,
            host: self.host.clone(),
            port: self.port,
            algorithm: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            changed,
            line,
        };
        let _ = self
            .ev_tx
            .send(ClientEvent::HostKey(HostKeyChallenge { prompt, reply: reply_tx }));
        (self.waker)();
        Ok(reply_rx.await.unwrap_or(false))
    }
}

fn client_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    })
}

async fn prompt_secret(
    tab_id: u64,
    title: String,
    prompt: String,
    masked: bool,
    ev_tx: &mpsc::UnboundedSender<ClientEvent>,
    waker: &Waker,
) -> Option<String> {
    let (tx, rx) = oneshot::channel();
    let _ = ev_tx.send(ClientEvent::AuthPrompt(AuthChallenge {
        prompt: InteractivePrompt { tab_id, title, prompt, masked },
        reply: tx,
    }));
    waker();
    rx.await.ok().flatten()
}

fn connect_and_auth<'a>(
    tab_id: u64,
    spec: &'a ConnectSpec,
    ev_tx: &'a mpsc::UnboundedSender<ClientEvent>,
    waker: &'a Waker,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<client::Handle<SshHandler>>> + Send + 'a>> {
    Box::pin(async move {
        let handler = SshHandler {
            tab_id,
            host: spec.addr.clone(),
            port: spec.port,
            known_hosts_override: spec.known_hosts_override.clone(),
            trust_any_for_test: spec.trust_any_host_key_for_test,
            ev_tx: ev_tx.clone(),
            waker: waker.clone(),
        };
        let mut handle = if let Some(jump) = &spec.jump {
            let jump_handle = connect_and_auth(tab_id, jump, ev_tx, waker)
                .await
                .with_context(|| format!("connecting via jump host {}", jump.host_name))?;
            let tunnel = jump_handle
                .channel_open_direct_tcpip(spec.addr.clone(), spec.port as u32, "127.0.0.1", 0)
                .await
                .context("opening direct-tcpip jump tunnel")?;
            client::connect_stream(client_config(), tunnel.into_stream(), handler)
                .await
                .with_context(|| format!("SSH handshake through jump host to {}:{}", spec.addr, spec.port))?
        } else {
            client::connect(client_config(), (spec.addr.as_str(), spec.port), handler)
                .await
                .with_context(|| format!("connecting to {}:{}", spec.addr, spec.port))?
        };

        authenticate(tab_id, &mut handle, spec, ev_tx, waker).await?;
        Ok(handle)
    })
}

async fn authenticate(
    tab_id: u64,
    handle: &mut client::Handle<SshHandler>,
    spec: &ConnectSpec,
    ev_tx: &mpsc::UnboundedSender<ClientEvent>,
    waker: &Waker,
) -> Result<()> {
    let best_hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
    let user = spec.user.as_str();

    match &spec.auth {
        ResolvedAuth::PrivateKeyPem { pem, passphrase } => {
            let key = match decode_secret_key(pem, passphrase.as_deref()) {
                Ok(k) => k,
                Err(russh::keys::Error::KeyIsEncrypted) => {
                    let pass = prompt_secret(
                        tab_id,
                        format!("Key Passphrase ({})", spec.host_name),
                        "Enter private key passphrase:".into(),
                        true,
                        ev_tx,
                        waker,
                    )
                    .await
                    .context("passphrase prompt cancelled")?;
                    decode_secret_key(pem, Some(&pass)).context("decrypting vault private key")?
                }
                Err(e) => return Err(e).context("parsing vault private key"),
            };
            let alg = if key.algorithm().is_rsa() { best_hash } else { None };
            let res = handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), alg))
                .await?;
            if res.success() {
                return Ok(());
            }
            bail!("server rejected vault private key for {user}@{}", spec.addr);
        }
        ResolvedAuth::Password(pw) => {
            if handle.authenticate_password(user, pw).await?.success() {
                return Ok(());
            }
            // Some servers require keyboard-interactive for password auth
            if try_kbd_interactive(tab_id, handle, user, Some(pw.as_str()), spec, ev_tx, waker).await? {
                return Ok(());
            }
            bail!("password authentication failed for {user}@{}", spec.addr);
        }
        ResolvedAuth::KeyFile { path, passphrase } => {
            let expanded = expand_tilde(path);
            let key = match load_secret_key(&expanded, passphrase.as_deref()) {
                Ok(k) => k,
                Err(russh::keys::Error::KeyIsEncrypted) => {
                    let pass = prompt_secret(
                        tab_id,
                        format!("Key Passphrase ({})", spec.host_name),
                        format!("Passphrase for {path}:"),
                        true,
                        ev_tx,
                        waker,
                    )
                    .await
                    .context("passphrase prompt cancelled")?;
                    load_secret_key(&expanded, Some(&pass)).context("decrypting key file")?
                }
                Err(e) => return Err(e).with_context(|| format!("loading key file {path}")),
            };
            let alg = if key.algorithm().is_rsa() { best_hash } else { None };
            if handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), alg))
                .await?
                .success()
            {
                return Ok(());
            }
            bail!("server rejected key file {path}");
        }
        ResolvedAuth::Agent => {
            if try_ssh_agent(handle, user, best_hash).await {
                return Ok(());
            }
            // Try common default local keys before prompting interactively
            for name in ["id_ed25519", "id_rsa", "id_ecdsa"] {
                let p = crate::config::home_dir().join(".ssh").join(name);
                if p.is_file()
                    && let Ok(key) = load_secret_key(&p, None)
                {
                    let alg = if key.algorithm().is_rsa() { best_hash } else { None };
                    if handle
                        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), alg))
                        .await
                        .is_ok_and(|r| r.success())
                    {
                        return Ok(());
                    }
                }
            }
            // Fall back to interactive password
            prompt_password_auth(tab_id, handle, user, spec, ev_tx, waker).await
        }
        ResolvedAuth::Prompt => prompt_password_auth(tab_id, handle, user, spec, ev_tx, waker).await,
    }
}

async fn try_ssh_agent(
    handle: &mut client::Handle<SshHandler>,
    user: &str,
    best_hash: Option<HashAlg>,
) -> bool {
    #[cfg(unix)]
    {
        let Ok(mut agent) = AgentClient::connect_env().await else {
            return false;
        };
        let Ok(identities) = agent.request_identities().await else {
            return false;
        };
        for pubkey in identities {
            let alg = if pubkey.algorithm().is_rsa() { best_hash } else { None };
            if handle
                .authenticate_publickey_with(user, pubkey, alg, &mut agent)
                .await
                .is_ok_and(|r| r.success())
            {
                return true;
            }
        }
    }
    false
}

async fn prompt_password_auth(
    tab_id: u64,
    handle: &mut client::Handle<SshHandler>,
    user: &str,
    spec: &ConnectSpec,
    ev_tx: &mpsc::UnboundedSender<ClientEvent>,
    waker: &Waker,
) -> Result<()> {
    let pw = prompt_secret(
        tab_id,
        format!("SSH Login ({})", spec.host_name),
        format!("Password for {user}@{}:", spec.addr),
        true,
        ev_tx,
        waker,
    )
    .await
    .context("authentication cancelled")?;
    if handle.authenticate_password(user, &pw).await?.success() {
        return Ok(());
    }
    if try_kbd_interactive(tab_id, handle, user, Some(pw.as_str()), spec, ev_tx, waker).await? {
        return Ok(());
    }
    bail!("authentication failed for {user}@{}", spec.addr);
}

async fn try_kbd_interactive(
    tab_id: u64,
    handle: &mut client::Handle<SshHandler>,
    user: &str,
    initial_pw: Option<&str>,
    spec: &ConnectSpec,
    ev_tx: &mpsc::UnboundedSender<ClientEvent>,
    waker: &Waker,
) -> Result<bool> {
    let mut resp = handle.authenticate_keyboard_interactive_start(user, None).await?;
    let mut used_initial = false;
    loop {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                let mut answers = Vec::with_capacity(prompts.len());
                for p in prompts {
                    if !used_initial
                        && let Some(pw) = initial_pw
                        && p.prompt.to_ascii_lowercase().contains("pass")
                    {
                        used_initial = true;
                        answers.push(pw.to_string());
                        continue;
                    }
                    let title = if name.is_empty() {
                        format!("SSH Auth ({})", spec.host_name)
                    } else {
                        name.clone()
                    };
                    let msg = if instructions.is_empty() {
                        p.prompt
                    } else {
                        format!("{instructions}\n{}", p.prompt)
                    };
                    let ans = prompt_secret(tab_id, title, msg, !p.echo, ev_tx, waker)
                        .await
                        .unwrap_or_default();
                    answers.push(ans);
                }
                resp = handle.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        crate::config::home_dir().join(rest)
    } else {
        PathBuf::from(p)
    }
}

pub fn spawn_session(
    rt: &tokio::runtime::Handle,
    tab_id: u64,
    spec: ConnectSpec,
    screen: VteScreen,
    cols: u16,
    rows: u16,
    open_sftp_now: bool,
    ev_tx: mpsc::UnboundedSender<ClientEvent>,
    waker: Waker,
) -> mpsc::UnboundedSender<ShellCmd> {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    rt.spawn(async move {
        screen.write_local_banner(&format!(
            "\x1b[1;33m[N7-SSH]\x1b[0m Connecting to {}@{}:{}...\r\n",
            spec.user, spec.addr, spec.port
        ));
        waker();

        let handle = match connect_and_auth(tab_id, &spec, &ev_tx, &waker).await {
            Ok(h) => Arc::new(h),
            Err(e) => {
                screen.write_local_banner(&format!("\r\n\x1b[1;31m[ERROR]\x1b[0m {e:#}\r\n"));
                let _ = ev_tx.send(ClientEvent::Error { tab_id, error: format!("{e:#}") });
                waker();
                return;
            }
        };

        let mut shell_chan = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => {
                let _ = ev_tx.send(ClientEvent::Error { tab_id, error: format!("open session: {e}") });
                waker();
                return;
            }
        };

        if let Err(e) = shell_chan
            .request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
            .await
        {
            let _ = ev_tx.send(ClientEvent::Error { tab_id, error: format!("request_pty: {e}") });
            waker();
            return;
        }
        if let Err(e) = shell_chan.request_shell(true).await {
            let _ = ev_tx.send(ClientEvent::Error { tab_id, error: format!("request_shell: {e}") });
            waker();
            return;
        }

        let _ = ev_tx.send(ClientEvent::Connected { tab_id });
        waker();

        let mut sftp_started = false;
        if open_sftp_now {
            sftp_started = true;
            start_sftp_channel(
                handle.clone(),
                tab_id,
                spec.sftp_default_dir.clone(),
                ev_tx.clone(),
                waker.clone(),
            );
        }

        let mut reason = "Session closed".to_string();
        loop {
            tokio::select! {
                msg = shell_chan.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            if let Some(cwd) = screen.feed(&data) && spec.follow_cwd {
                                let _ = ev_tx.send(ClientEvent::CwdChanged { tab_id, path: cwd });
                            }
                            waker();
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            reason = format!("Remote shell exited ({exit_status})");
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ShellCmd::Data(bytes)) => {
                            if shell_chan.data(&bytes[..]).await.is_err() {
                                reason = "Connection lost".into();
                                break;
                            }
                        }
                        Some(ShellCmd::Resize { cols, rows }) => {
                            let _ = shell_chan.window_change(cols as u32, rows as u32, 0, 0).await;
                        }
                        Some(ShellCmd::OpenSftp) => {
                            if !sftp_started {
                                sftp_started = true;
                                start_sftp_channel(
                                    handle.clone(),
                                    tab_id,
                                    spec.sftp_default_dir.clone(),
                                    ev_tx.clone(),
                                    waker.clone(),
                                );
                            }
                        }
                        Some(ShellCmd::Close) | None => {
                            let _ = shell_chan.eof().await;
                            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
                            reason = "Disconnected by user".into();
                            break;
                        }
                    }
                }
            }
        }

        screen.write_local_banner(&format!("\r\n\x1b[1;33m[N7-SSH]\x1b[0m {reason}\r\n"));
        let _ = ev_tx.send(ClientEvent::Disconnected { tab_id, reason });
        waker();
    });
    cmd_tx
}

fn start_sftp_channel(
    handle: Arc<client::Handle<SshHandler>>,
    tab_id: u64,
    initial_dir: Option<String>,
    ev_tx: mpsc::UnboundedSender<ClientEvent>,
    waker: Waker,
) {
    tokio::spawn(async move {
        let chan = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => {
                let _ = ev_tx.send(ClientEvent::SftpEvent {
                    tab_id,
                    ev: SftpEvent::Error(format!("SFTP channel open failed: {e}")),
                });
                waker();
                return;
            }
        };
        if let Err(e) = chan.request_subsystem(true, "sftp").await {
            let _ = ev_tx.send(ClientEvent::SftpEvent {
                tab_id,
                ev: SftpEvent::Error(format!("SFTP subsystem unavailable: {e}")),
            });
            waker();
            return;
        }
        let sftp = match SftpSession::new(chan.into_stream()).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let _ = ev_tx.send(ClientEvent::SftpEvent {
                    tab_id,
                    ev: SftpEvent::Error(format!("SFTP handshake failed: {e}")),
                });
                waker();
                return;
            }
        };
        let (sftp_cmd_tx, sftp_cmd_rx) = mpsc::unbounded_channel();
        let (sftp_ev_tx, mut sftp_ev_rx) = mpsc::unbounded_channel();
        let _ = ev_tx.send(ClientEvent::SftpReady { tab_id, tx: sftp_cmd_tx });
        waker();

        let forward_tx = ev_tx.clone();
        let forward_waker = waker.clone();
        tokio::spawn(async move {
            while let Some(ev) = sftp_ev_rx.recv().await {
                if forward_tx.send(ClientEvent::SftpEvent { tab_id, ev }).is_err() {
                    break;
                }
                forward_waker();
            }
        });

        run_sftp_worker(sftp, initial_dir, sftp_cmd_rx, sftp_ev_tx, waker).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::sftp::{SftpCmd, SftpEvent};
    use russh::{
        Channel, ChannelId, CryptoVec,
        keys::{Algorithm, PrivateKey},
        server::{self, Auth, Msg, Server as _, Session},
    };
    use russh_sftp::protocol::{Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode};
    use std::{
        collections::HashMap,
        sync::atomic::AtomicBool,
    };

    #[derive(Clone)]
    struct TestSshServer {
        fs_root: PathBuf,
    }

    struct TestSshConn {
        fs_root: PathBuf,
        sftp_chans: HashMap<ChannelId, Channel<Msg>>,
    }

    impl server::Server for TestSshServer {
        type Handler = TestSshConn;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self::Handler {
            TestSshConn { fs_root: self.fs_root.clone(), sftp_chans: HashMap::new() }
        }
    }

    impl server::Handler for TestSshConn {
        type Error = anyhow::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
            if user == "tester" && password == "retro-pass" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(&mut self, channel: Channel<Msg>, _: &mut Session) -> Result<bool> {
            self.sftp_chans.insert(channel.id(), channel);
            Ok(true)
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _: &str,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
            _: &[(russh::Pty, u32)],
            session: &mut Session,
        ) -> Result<()> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
            session.channel_success(channel)?;
            session.data(channel, CryptoVec::from_slice(b"WELCOME N7\r\n\x1b]7;file://test/work\x07"))?;
            Ok(())
        }

        async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<()> {
            // Echo back typed bytes to verify live PTY round-trip
            session.data(channel, CryptoVec::from_slice(data))?;
            Ok(())
        }

        async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<()> {
            if name == "sftp"
                && let Some(ch) = self.sftp_chans.remove(&channel)
            {
                session.channel_success(channel)?;
                let handler = TestSftpHandler::new(self.fs_root.clone());
                tokio::spawn(async move {
                    russh_sftp::server::run(ch.into_stream(), handler).await;
                });
            }
            Ok(())
        }
    }

    struct TestSftpHandler {
        root: PathBuf,
        next_handle: u64,
        files: HashMap<String, PathBuf>,
        dirs: HashMap<String, (PathBuf, bool)>,
    }

    impl TestSftpHandler {
        fn new(root: PathBuf) -> Self {
            Self { root, next_handle: 1, files: HashMap::new(), dirs: HashMap::new() }
        }

        fn resolve(&self, p: &str) -> PathBuf {
            let clean = p.trim_start_matches('/').trim_start_matches('.');
            if clean.is_empty() { self.root.clone() } else { self.root.join(clean.trim_start_matches('/')) }
        }

        fn ok(id: u32) -> Status {
            Status { id, status_code: StatusCode::Ok, error_message: "ok".into(), language_tag: "en".into() }
        }
    }

    impl russh_sftp::server::Handler for TestSftpHandler {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
            let p = if path == "." || path.is_empty() { "/".into() } else { path };
            Ok(Name { id, files: vec![File::dummy(p)] })
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
            let h = format!("d{}", self.next_handle);
            self.next_handle += 1;
            self.dirs.insert(h.clone(), (self.resolve(&path), false));
            Ok(Handle { id, handle: h })
        }

        async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
            let Some((dir, done)) = self.dirs.get_mut(&handle) else { return Err(StatusCode::Failure) };
            if *done {
                return Err(StatusCode::Eof);
            }
            *done = true;
            let mut files = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&*dir) {
                for e in rd.flatten() {
                    let meta = e.metadata().ok();
                    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                    let size = meta.as_ref().map_or(0, |m| m.len());
                    let attrs = FileAttributes {
                        size: Some(size),
                        permissions: Some(if is_dir { 0o040755 } else { 0o100644 }),
                        ..Default::default()
                    };
                    files.push(File::new(e.file_name().to_string_lossy().to_string(), attrs));
                }
            }
            Ok(Name { id, files })
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: OpenFlags,
            _: FileAttributes,
        ) -> Result<Handle, Self::Error> {
            let path = self.resolve(&filename);
            if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&path, b"").map_err(|_| StatusCode::Failure)?;
            } else if !path.is_file() {
                return Err(StatusCode::NoSuchFile);
            }
            let h = format!("f{}", self.next_handle);
            self.next_handle += 1;
            self.files.insert(h.clone(), path);
            Ok(Handle { id, handle: h })
        }

        async fn read(&mut self, id: u32, handle: String, offset: u64, len: u32) -> Result<Data, Self::Error> {
            let Some(path) = self.files.get(&handle) else { return Err(StatusCode::Failure) };
            let bytes = std::fs::read(path).map_err(|_| StatusCode::Failure)?;
            let start = offset as usize;
            if start >= bytes.len() {
                return Err(StatusCode::Eof);
            }
            let end = (start + len as usize).min(bytes.len());
            Ok(Data { id, data: bytes[start..end].to_vec() })
        }

        async fn write(&mut self, id: u32, handle: String, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
            let Some(path) = self.files.get(&handle) else { return Err(StatusCode::Failure) };
            let mut cur = std::fs::read(path).unwrap_or_default();
            let off = offset as usize;
            if cur.len() < off + data.len() {
                cur.resize(off + data.len(), 0);
            }
            cur[off..off + data.len()].copy_from_slice(&data);
            std::fs::write(path, cur).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok(id))
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let p = self.resolve(&path);
            let meta = std::fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
            Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(meta.len()),
                    permissions: Some(if meta.is_dir() { 0o040755 } else { 0o100644 }),
                    ..Default::default()
                },
            })
        }

        async fn mkdir(&mut self, id: u32, path: String, _: FileAttributes) -> Result<Status, Self::Error> {
            std::fs::create_dir_all(self.resolve(&path)).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok(id))
        }

        async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
            std::fs::remove_file(self.resolve(&filename)).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok(id))
        }

        async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
            self.files.remove(&handle);
            self.dirs.remove(&handle);
            Ok(Self::ok(id))
        }
    }

    #[tokio::test]
    async fn multiplexed_ssh_shell_and_sftp_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        let local_root = tmp.path().join("local");
        std::fs::create_dir_all(&remote_root).unwrap();
        std::fs::create_dir_all(&local_root).unwrap();
        std::fs::write(remote_root.join("hello.txt"), "initial-config").unwrap();

        let host_key = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut srv = TestSshServer { fs_root: remote_root.clone() };
        tokio::spawn(async move {
            let _ = srv.run_on_socket(cfg, &listener).await;
        });

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let screen = VteScreen::new(80, 24);
        let spec = ConnectSpec {
            host_id: "test-srv".into(),
            host_name: "Test Server".into(),
            addr: "127.0.0.1".into(),
            port,
            user: "tester".into(),
            auth: ResolvedAuth::Password("retro-pass".into()),
            sftp_default_dir: Some("/".into()),
            follow_cwd: true,
            jump: None,
            known_hosts_override: None,
            trust_any_host_key_for_test: true,
        };
        let shell_tx = spawn_session(
            &tokio::runtime::Handle::current(),
            1,
            spec,
            screen.clone(),
            80,
            24,
            true,
            ev_tx,
            Arc::new(|| {}),
        );

        let mut sftp_tx = None;
        let mut saw_connected = false;
        let mut saw_cwd = false;
        let mut saw_initial_list = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !(saw_connected && saw_cwd && saw_initial_list && sftp_tx.is_some()) {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv()).await.unwrap().unwrap();
            match ev {
                ClientEvent::Connected { .. } => {
                    saw_connected = true;
                    let _ = shell_tx.send(ShellCmd::Data(b"ping-n7ssh\r\n".to_vec()));
                }
                ClientEvent::CwdChanged { path, .. } => {
                    assert_eq!(path, "/work");
                    saw_cwd = true;
                }
                ClientEvent::SftpReady { tx, .. } => sftp_tx = Some(tx),
                ClientEvent::SftpEvent { ev: SftpEvent::Listed { entries, .. }, .. } => {
                    if entries.iter().any(|e| e.name == "hello.txt") {
                        saw_initial_list = true;
                    }
                }
                ClientEvent::Error { error, .. } => panic!("SSH error: {error}"),
                _ => {}
            }
        }

        let sftp_tx = sftp_tx.unwrap();

        // 1. Multi-chunk streaming Upload (150 KiB -> 3 chunks) & Download checksum check
        let payload: Vec<u8> = (0..150_000u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let src_file = local_root.join("blob.bin");
        let dst_file = local_root.join("blob-downloaded.bin");
        std::fs::write(&src_file, &payload).unwrap();

        let _ = sftp_tx.send(SftpCmd::Mkdir("/sub".into()));
        let _ = sftp_tx.send(SftpCmd::Upload {
            id: 1,
            local: src_file,
            remote: "/sub/blob.bin".into(),
            cancel: Arc::new(AtomicBool::new(false)),
        });

        let mut uploaded = false;
        while !uploaded {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv()).await.unwrap().unwrap();
            if let ClientEvent::SftpEvent { ev: SftpEvent::Transfer(p), .. } = ev && p.finished {
                assert!(p.error.is_none(), "upload error: {:?}", p.error);
                assert_eq!(p.done, payload.len() as u64);
                uploaded = true;
            }
        }

        let _ = sftp_tx.send(SftpCmd::Download {
            id: 2,
            remote: "/sub/blob.bin".into(),
            local: dst_file.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
        });

        let mut downloaded = false;
        while !downloaded {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv()).await.unwrap().unwrap();
            if let ClientEvent::SftpEvent { ev: SftpEvent::Transfer(p), .. } = ev && p.finished {
                assert!(p.error.is_none(), "download error: {:?}", p.error);
                downloaded = true;
            }
        }
        assert_eq!(std::fs::read(&dst_file).unwrap(), payload, "downloaded bytes must match uploaded bytes");

        // 2. Quick-Edit text read & write over SFTP
        let _ = sftp_tx.send(SftpCmd::ReadText { remote: "/hello.txt".into() });
        let mut loaded_text = None;
        while loaded_text.is_none() {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv()).await.unwrap().unwrap();
            if let ClientEvent::SftpEvent { ev: SftpEvent::TextLoaded { content, .. }, .. } = ev {
                loaded_text = Some(content);
            }
        }
        assert_eq!(loaded_text.unwrap(), "initial-config");

        let _ = sftp_tx.send(SftpCmd::WriteText {
            remote: "/hello.txt".into(),
            content: "updated-via-n7ssh".into(),
        });
        let mut saved = false;
        while !saved {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv()).await.unwrap().unwrap();
            if let ClientEvent::SftpEvent { ev: SftpEvent::TextSaved { .. }, .. } = ev {
                saved = true;
            }
        }
        assert_eq!(std::fs::read_to_string(remote_root.join("hello.txt")).unwrap(), "updated-via-n7ssh");

        let _ = shell_tx.send(ShellCmd::Close);
    }
}
