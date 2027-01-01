//! Time-based one-time password (TOTP, RFC 6238) helpers for vault unlock.
//!
//! The vault master key is derived with Argon2id from a random 160-bit TOTP
//! secret, and unlocking requires a valid 6-digit TOTP code before the key is
//! derived. By default the secret lives only in the per-machine config
//! directory (mode 0600), so a synced repo alone cannot be decrypted and a
//! second machine needs the Base32 secret entered once. The user may
//! explicitly opt in to syncing a passphrase-encrypted copy in the repo
//! (`totp.secret.enc`, TOTP Backup modal) so second machines adopt it after
//! entering the sync passphrase once at unlock.

use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha1::Sha1;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PERIOD_SECS: u64 = 30;
pub const DIGITS: u32 = 6;
pub const SECRET_BYTES: usize = 20;

type HmacSha1 = Hmac<Sha1>;

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Current Unix time in seconds.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Per-machine file holding the Base32 TOTP secret (not synced unless the
/// user opted in to the repo-local synced copy).
pub fn default_secret_path() -> PathBuf {
    crate::config::config_dir().join("totp.secret")
}

/// Generates a fresh random 160-bit TOTP secret encoded as canonical Base32.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_padding = false;
    for raw in input.chars() {
        if matches!(raw, ' ' | '-' | '\t' | '\n' | '\r') {
            continue;
        }
        if raw == '=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            bail!("invalid base32 data after padding");
        }
        let c = raw.to_ascii_uppercase();
        let val = match c {
            'A'..='Z' => c as u8 - b'A',
            '2'..='7' => c as u8 - b'2' + 26,
            _ => bail!("invalid base32 character '{raw}'"),
        } as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        bail!("empty base32 secret");
    }
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        bail!("invalid base32 padding bits");
    }
    Ok(out)
}

/// Validates a Base32 secret and returns its canonical uppercase form.
pub fn normalize_secret(input: &str) -> Result<String> {
    let bytes = base32_decode(input)?;
    if bytes.len() < 10 {
        bail!("TOTP secret is too short (need at least 80 bits / 16 Base32 chars)");
    }
    if bytes.len() > 64 {
        bail!("TOTP secret is too long");
    }
    Ok(base32_encode(&bytes))
}

/// Parses either a raw Base32 secret or an `otpauth://...` provisioning URI
/// (extracting its `secret=` query parameter) and returns canonical Base32.
pub fn parse_secret_input(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| anyhow::anyhow!("otpauth URI is missing query parameters"))?;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case("secret") {
                return normalize_secret(v);
            }
        }
        bail!("otpauth URI does not contain a secret= parameter");
    }
    normalize_secret(trimmed)
}

/// RFC 4226 HOTP value for a raw secret and moving counter.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC-SHA1 accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] & 0x7f) as u32) << 24
        | (digest[offset + 1] as u32) << 16
        | (digest[offset + 2] as u32) << 8
        | (digest[offset + 3] as u32);
    binary % 10u32.pow(digits)
}

/// Computes the 6-digit TOTP code for a Base32 secret at `unix_secs`.
#[cfg(test)]
pub fn code_for_secret(secret_b32: &str, unix_secs: u64) -> Result<String> {
    let secret = base32_decode(secret_b32)?;
    Ok(format!("{:06}", hotp(&secret, unix_secs / PERIOD_SECS, DIGITS)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies a 6-digit code for `unix_secs`, allowing +/- one 30s step for skew.
pub fn verify_code(secret_b32: &str, code: &str, unix_secs: u64) -> bool {
    let candidate = code.trim();
    if candidate.len() != DIGITS as usize || !candidate.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(secret) = base32_decode(secret_b32) else {
        return false;
    };
    let step = (unix_secs / PERIOD_SECS) as i64;
    for delta in [-1i64, 0, 1] {
        let counter = step + delta;
        if counter < 0 {
            continue;
        }
        let expected = format!("{:06}", hotp(&secret, counter as u64, DIGITS));
        if constant_time_eq(expected.as_bytes(), candidate.as_bytes()) {
            return true;
        }
    }
    false
}

/// Standard `otpauth://` provisioning URI for authenticator apps. SHA1, 6
/// digits and a 30s period are the TOTP defaults, so they are omitted to keep
/// the encoded QR code compact.
pub fn otpauth_uri(secret_b32: &str) -> String {
    format!("otpauth://totp/n7ssh:vault?secret={secret_b32}&issuer=n7ssh")
}

/// Encodes `text` as a QR code matrix (row-major, `true` = dark module).
pub fn qr_matrix(text: &str) -> Result<Vec<Vec<bool>>> {
    let code = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium)
        .map_err(|e| anyhow::anyhow!("failed to encode QR code: {e}"))?;
    let size = code.size() as usize;
    let mut rows = Vec::with_capacity(size);
    for y in 0..size {
        let mut row = Vec::with_capacity(size);
        for x in 0..size {
            row.push(code.get_module(x as i32, y as i32));
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Loads the per-machine TOTP secret, returning canonical Base32 when valid.
pub fn load_local_secret(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    normalize_secret(text.trim()).ok()
}

/// Writes the TOTP secret with owner-only permissions (0600 on Unix).
pub fn save_local_secret(path: &Path, secret_b32: &str) -> Result<()> {
    let canonical = normalize_secret(secret_b32)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        writeln!(file, "{canonical}")?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, format!("{canonical}\n"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn base32_roundtrip_and_rfc_secret() {
        assert_eq!(base32_encode(b"12345678901234567890"), RFC_SECRET_B32);
        assert_eq!(base32_decode(RFC_SECRET_B32).unwrap(), b"12345678901234567890");
        assert_eq!(
            base32_decode("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(normalize_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), RFC_SECRET_B32);
        assert!(base32_decode("not-base32!").is_err());
        assert!(normalize_secret("MZXW6===").is_err(), "too short for a vault secret");
        let generated = generate_secret();
        assert_eq!(generated.len(), 32);
        assert_eq!(normalize_secret(&generated).unwrap(), generated);
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        let secret = b"12345678901234567890";
        let vectors: [(u64, u32); 6] = [
            (59, 94287082),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ];
        for (time, expected) in vectors {
            assert_eq!(hotp(secret, time / PERIOD_SECS, 8), expected, "T={time}");
        }
        assert_eq!(code_for_secret(RFC_SECRET_B32, 59).unwrap(), "287082");
    }

    #[test]
    fn verify_code_tolerates_one_step_skew_only() {
        let secret = generate_secret();
        let t = 1_700_000_000u64;
        let step = PERIOD_SECS;
        let code = code_for_secret(&secret, t).unwrap();
        assert!(verify_code(&secret, &code, t));
        assert!(verify_code(&secret, &code, t - step));
        assert!(verify_code(&secret, &code, t + step));
        assert!(!verify_code(&secret, &code, t + 2 * step));
        assert!(!verify_code(&secret, &code, t - 2 * step));
        assert!(!verify_code(&secret, "12345", t));
        assert!(!verify_code(&secret, "abcdef", t));
        let bad = if code == "000000" { "000001" } else { "000000" };
        assert!(!verify_code(&secret, bad, t));
    }

    #[test]
    fn local_secret_roundtrip_with_owner_only_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nested").join("totp.secret");
        let secret = generate_secret();
        assert!(load_local_secret(&path).is_none());
        save_local_secret(&path, &secret.to_ascii_lowercase()).unwrap();
        assert_eq!(load_local_secret(&path).as_deref(), Some(secret.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(otpauth_uri(&secret).starts_with("otpauth://totp/n7ssh:vault?secret="));
    }

    #[test]
    fn qr_matrix_encodes_otpauth_uri_with_finder_pattern() {
        let secret = generate_secret();
        let uri = otpauth_uri(&secret);
        let m = qr_matrix(&uri).unwrap();
        let n = m.len();
        assert!(m.iter().all(|row| row.len() == n), "matrix must be square");
        assert!(n >= 21 && n <= 45 && (n - 21) % 4 == 0, "unexpected QR size {n}");
        // Top-left finder pattern: dark outer ring, white ring, dark center.
        assert!(m[0][0] && m[0][6] && m[6][0] && m[6][6]);
        assert!(!m[1][1] && !m[5][5]);
        assert!(m[2][2] && m[3][3] && m[4][4]);
        // Bottom-right finder pattern present too.
        assert!(m[n - 1][n - 1] && m[n - 7][n - 7]);
    }

    #[test]
    fn parse_secret_input_accepts_base32_and_otpauth_uri() {
        let secret = generate_secret();
        let uri = otpauth_uri(&secret);
        assert_eq!(parse_secret_input(&secret).unwrap(), secret);
        assert_eq!(parse_secret_input(&secret.to_ascii_lowercase()).unwrap(), secret);
        assert_eq!(parse_secret_input(&uri).unwrap(), secret);
        assert!(parse_secret_input("otpauth://totp/n7ssh:vault?issuer=n7ssh").is_err());
        assert!(parse_secret_input("otpauth://totp/n7ssh:vault").is_err());
    }
}
