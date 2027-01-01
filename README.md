# n7ssh

A lightweight, single-binary retro CRT SSH and SFTP manager inspired by Nexus-7, with a Git-synced host inventory and encrypted credential vault.

![n7ssh CRT preview](docs/crt-preview.png)

## Highlights

- **Single ~6.4 MB static-link-minimal binary** (compiled with `opt-level = 3` for SIMD CRT rendering; links only `libc`, `libm`, `libgcc_s`; no OpenSSL, libssh2, libgit2, Electron, or OpenGL).
- **Nexus-7 retro CRT interface:** `ratatui` TUI rendered into a zero-GPU CPU pixel buffer (`winit` + `softbuffer`) with embedded Terminus bitmap fonts, damage-tracked phosphor glow, scanlines, rounded CRT vignette, and 5 built-in themes (`CRT-Orange`, `Amber`, `Aurora`, `DOS-Blue`, `Paper-White`).
- **Terminal fallback (`--tui`):** runs the exact same interface inside any terminal emulator or headless SSH session.
- **Pure-Rust multiplexed SSH + SFTP (`russh` + `russh-sftp`):** opens both the interactive PTY shell (`alacritty_terminal` VTE) and the side SFTP subsystem on a single authenticated SSH connection (no duplicate login or 2FA prompt). Supports `ProxyJump` bastions, `known_hosts` TOFU verification, SSH agent, key files, passwords, and keyboard-interactive auth.
- **Side SFTP panel (`F3`):** browse remote directories alongside your shell, optionally follow shell `cd` via OSC 7, drag & drop files or folders to upload (or use the built-in File Picker), stream chunked uploads/downloads with live progress & cancel (`[×]` or `Esc`), `mkdir`/`rename`/`chmod`/`delete`, and quick-edit small remote config files in place.
- **Git-backed inventory + TOTP-locked encrypted vault:** host metadata lives in readable per-host TOML files (`hosts/<id>.toml`) for clean Git diffs and merges, while passwords and private keys are encrypted at rest with **Argon2id + XChaCha20-Poly1305** (`secrets/<id>.enc`, AAD-bound per secret ID, `zeroize` on drop). Vaults unlock with a 6-digit **TOTP** code from an authenticator app: the Argon2id master key is derived from a random 160-bit TOTP secret kept on your machine (`~/.config/n7ssh/totp.secret`, mode 0600) and — only if you opt in via the TOTP Backup modal (`s`) — also synced to the vault repo encrypted under a sync passphrase you choose (`totp.secret.enc`, Argon2id + XChaCha20-Poly1305), so other PCs adopt it after entering the passphrase once at unlock. Legacy passphrase vaults still unlock. Syncs via the system `git` binary with an in-app merge conflict resolver.
- **Private-token Git wizard (`F4`):** uses your existing SSH keys/credential helper as-is, or accepts a GitHub/GitLab personal access token — validates it, lists your repos with search, connects with one keypress, or creates a new **always-private** repo marked with `.n7ssh.json`. On a second PC, paste the same token and pick the n7ssh-marked repo to connect.

## Build & Run

Requires Rust 1.88+ and `git` on `PATH` for remote sync (`curl` on `PATH` for the GitHub/GitLab token wizard).

```sh
cargo build --release
./target/release/n7ssh
```

### Options

```text
--tui                 Run inside the current terminal (no CRT window)
--no-crt              Disable CRT glow, scanlines, and vignette
--repo <PATH>         Override Git inventory/vault repository path
--theme <NAME>        Theme (CRT-Orange, Amber, Aurora, DOS-Blue, Paper-White)
--screenshot <FILE>   Render one CRT frame to a PPM image and exit
```

Headless TUI-only build (excludes windowing dependencies):

```sh
cargo build --release --no-default-features --features tui
```

## Keyboard, Mouse & Copy/Paste

All top bar badges (`GIT`, `VAULT`, `CRT`), session tabs (including `×` close and middle-click close), bottom menu buttons, welcome screen actions, sidebar buttons, transfer `[×]` cancel, and modal controls are clickable with the mouse — and every form/dialog (including `[ Browse... ]`) is fully navigable by keyboard.

### Global Controls

| Key / Mouse | Action |
|---|---|
| `F1` | Help overlay |
| `F2` / `F3` | Toggle Host Sidebar / SFTP Side Panel |
| `F4` | Git Config: existing-auth Remote URL, Auto-Sync, Save/Sync, and Token Setup wizard (PAT → validate → search/connect or create private repo) |
| `F5` | Sync inventory & encrypted vault with Git (opens `F4` if no remote is set) |
| `F6` | CRT Appearance, Theme, Font Size & `~/.ssh/config` import |
| `F10` | Lock / Unlock encrypted vault (TOTP code; first use enrolls your authenticator) |
| `Alt+Left` / `Alt+Right` | Switch pane focus (`Hosts` / `Terminal` / `SFTP`) |
| `Tab` | Cycle panes when not inside an active shell session |
| `Alt+1..9` / `Alt+W` | Switch / close SSH session tab (or click `×` / middle-click tab) |
| `Ctrl+Q` | Quit |

### SSH Terminal

| Key / Mouse | Action |
|---|---|
| Drag or Double-click | Select text & auto-copy to system clipboard |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | Copy selected text / Paste clipboard into shell |
| Middle-click / Right-click | Paste clipboard (Right-click copies first if text is selected) |
| `Shift+PageUp` / `Shift+PageDown` / Wheel | Scroll terminal scrollback buffer |
| `Enter` (when disconnected / error) | Reconnect the session |

### Hosts Sidebar (`F2`)

| Key / Mouse | Action |
|---|---|
| `Up` / `Down` / Wheel | Move host selection |
| `Enter` or Double-click | Connect to selected host |
| `a` / `e` / `d` | Add / Edit / Delete host |
| `k` | Open Encrypted Vault Secrets Manager |
| `i` | Import hosts from `~/.ssh/config` |
| `/` (`Esc` clears) | Filter hosts by name, group, or address |

### SFTP Side Panel (`F3`)

| Key / Mouse | Action |
|---|---|
| `Up` / `Down` / Wheel | Navigate remote directory entries |
| `Enter` or Double-click | Open directory or Quick-Edit remote text file |
| `Backspace` | Go to parent directory (`..`) |
| Drag & Drop files or folders | Queue & upload directly to remote directory (auto-opens SFTP if hidden) |
| `u` / `d` | Upload (text input + keyboard-focusable `[ Browse... ]`) / Download |
| `e` / `n` / `r` | Quick-Edit file / New directory (`mkdir`) / Rename |
| `m` / `x` or `Delete` | `chmod` (octal) / Delete file or directory |
| `g` / `.` / `s` | Go to remote path / Toggle hidden files / Toggle shell CWD sync |
| `Esc` or click `[×]` on transfer bar | Cancel active transfer, clear queued uploads, and remove partial remote file |

### Modals, Forms & File Picker

- **Navigation & Editing:** `Tab` / `Shift+Tab` / `Up` / `Down` move between fields (including `[ Browse... ]` buttons in Host Editor, New Vault Secret, and SFTP Upload Prompt); press `Enter` or `Space` on `[ Browse... ]` (or `Ctrl+O` / `F2` from anywhere in the modal) to open the CRT File Picker.
- **Vault Secret Picker:** with Vault Secret auth in Host Editor, press `Enter` or `F2` on the Secret ID row, or click `[ Search Vault ]`. Type to filter vault secrets by ID, label, or kind (`password` / `key`), use `Up` / `Down` / `PageUp` / `PageDown` to select, and press `Enter` or double-click to fill the Secret ID. `Esc` returns to the editor without changing the field.
- **Copy / Paste & Save:** `Ctrl+C` copy active field, `Ctrl+V` or Right-click paste, `Ctrl+S` save, `Esc` cancel/close.
- **Host Editor / New Secret:** `Left` / `Right` / `Space` cycle Auth Mode or Secret Kind; dropping a key file onto the window fills the key path directly.
- **Vault Secret Manager:** `a` add secret, `d` delete secret, `u` unlock vault.
- **TOTP vault:** first `F10` (or any vault unlock) generates a Base32 secret and displays a scannable QR code (plus the Base32 text for manual entry). Scan it with your authenticator app, then type the 6-digit code to confirm and create the vault (`Ctrl+C` copies the underlying `otpauth://` URI). Later unlocks ask only for the current 6-digit code. On another PC, paste the Base32 backup secret once alongside the code; it is saved locally (`~/.config/n7ssh/totp.secret`, mode 0600) for subsequent unlocks.
- **Legacy passphrase vault:** existing vaults created before TOTP still show the passphrase prompt and unlock normally.
- **CRT File Picker:** `Up` / `Down` / `PageUp` / `PageDown` browse, `Enter` open directory or select file, `Backspace` parent dir, `~` home dir, `.` hidden files, `/` filter, `Esc` back.
- **Quick Editor:** Arrow keys, `Home` / `End`, `Ctrl+C` / `Ctrl+V`, `Ctrl+S` save to server, `Esc` close.
- **Git Conflict Resolver:** `L` keep local, `R` take remote, `A` abort rebase, `Esc` close.
- **CRT Settings (`F6`):** `Up` / `Down` select option, `Left` / `Right` / `Enter` / `Space` cycle or toggle.

## Git Sync & Private Tokens

`F4` has two ways to connect a vault repository:

1. **Existing git auth (default):** paste an SSH or HTTPS remote URL on the Main step. n7ssh passes it straight to your system `git`, so your SSH keys, agent, or credential helper are used unchanged. When such auth is detected on the machine, the Main step says so.
2. **Private token wizard:** choose `[ Token Setup ]`, pick **GitHub** or **GitLab**, paste a personal access token (`Ctrl+V`), and choose `[ Validate & Load Repos ]`. The token is validated against the provider API, then:
   - **Connect an existing repo:** search/filter the account's repos (repos created by n7ssh carry an `[n7ssh]` badge), select one, and press `Enter`. A fresh machine clones it; a machine with local vault data links the remote and syncs (conflicts open the merge resolver).
   - **Create a new private repo:** type a name and choose `[ Create ]`. The repo is **always created private**, described as an n7ssh vault, and marked with the `.n7ssh.json` marker file committed to its root. n7ssh then connects and pushes your inventory.

Repository recognition uses the committed `.n7ssh.json` marker (`{"tool":"n7ssh","kind":"vault","version":1}`) plus the GitHub topic/description marker for instant badges in the repo list. Connecting to a repo without the marker still works but warns you, and connecting to a public repo shows a `PUBLIC` warning.

**Second PC:** install n7ssh, unlock or skip vault setup, press `F4` → `[ Token Setup ]`, paste the same token, and pick the n7ssh-marked repo from the searchable list — hosts, encrypted secrets, and themes arrive with the clone.

Token storage: a validated token is saved encrypted inside your vault (`secrets/git-pat-github.enc` / `secrets/git-pat-gitlab.enc`) when the vault is unlocked, and `[ Use Saved Token ]` reloads it next time. The HTTPS remote written to `.git/config` embeds the token for push/pull, while `config.toml` keeps only the clean URL. The token is never shown in clear text or written to logs. Reset a saved token from the Vault Secrets Manager (`k`).

## TOTP Vault Unlock

New vaults are created and unlocked with TOTP (RFC 6238, SHA-1, 6 digits, 30 s period, ±1 step clock skew):

1. Press `F10` on a fresh machine. n7ssh generates a random 160-bit secret and shows a QR code for the `otpauth://totp/n7ssh:vault?...` provisioning URI (scan it in your authenticator app, or enter the Base32 secret printed below it manually; `Ctrl+C` copies the URI).
2. Enter the current 6-digit code. n7ssh writes `vault.toml` with `kdf = "argon2id+totp"`, derives the XChaCha20-Poly1305 master key from the secret via Argon2id, saves the secret locally to `~/.config/n7ssh/totp.secret` (mode 0600), and unlocks.
3. Later unlocks only need the 6-digit code; `F10` locks immediately, zeroizing the master key.
4. **Second PC:** after cloning the repo, paste the Base32 backup secret shown at setup once, then the 6-digit code. The secret is verified against the vault canary and saved locally (`0600`) for future unlocks. If the secret was synced from another PC (step 5), enter the sync passphrase instead of the Base32 secret — the encrypted copy (`totp.secret.enc`) is decrypted, verified against the vault canary, adopted, and saved locally the first time you unlock.
5. **Optional secret sync (passphrase):** on a PC that has the local secret, open the vault → Vault Secrets Manager (`k`) → `t` (TOTP Backup), press `s`, and set a sync passphrase — the secret is written into the vault repo encrypted as `totp.secret.enc` (synced by the normal `F5` Git sync). The passphrase is never stored anywhere; on a new PC you enter it once in the unlock dialog plus the 6-digit code. Press `x` to remove the synced copy (it remains in older Git commits). **Trade-off:** anyone with the repo *and* the passphrase can decrypt the vault, so use a strong, unique passphrase — but the repo alone no longer suffices. The 6-digit code is still required at every unlock.

`vault.toml` (synced via Git) contains only KDF parameters, salt, and the encrypted canary; by default the TOTP secret itself is never committed, so the repository alone cannot decrypt secrets. It is only written into the repo when you explicitly opt in with `s` in the TOTP Backup modal, encrypted under a sync passphrase you choose (`totp.secret.enc`). The TOTP code gates in-app unlock, while the Argon2id-derived master key protects the encrypted files. Vaults created earlier with a master passphrase remain unlockable via the legacy passphrase prompt.

## Git Vault Layout

Default location: `~/.local/share/n7ssh/repo/`

```text
repo/
├── .n7ssh.json           # n7ssh vault marker (identifies repos created by n7ssh)
├── vault.toml            # Argon2id KDF params, salt, canary; kdf = "argon2id+totp" for TOTP vaults
├── totp.secret.enc       # OPTIONAL passphrase-encrypted TOTP secret copy (sync via TOTP Backup `s`)
├── hosts/<id>.toml       # Plaintext host info (name, group, host, port, user, auth ref, jump_host)
├── secrets/<id>.enc      # XChaCha20-Poly1305 AEAD-encrypted password or private key
└── themes/               # Optional custom TOML themes synced across machines
```

Per-machine (not synced by default): `~/.config/n7ssh/totp.secret` stores the Base32 TOTP secret with mode `0600`.

The Terminus fonts in `assets/fonts/` are licensed under the SIL Open Font License (`OFL.TXT`).
