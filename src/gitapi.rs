//! Git hosting provider API (GitHub / GitLab) for the F4 token wizard.
//!
//! All HTTP goes through the system `curl` binary (same philosophy as git ops
//! shelling out to system `git`), so the app keeps its small dependency tree.
//! Tokens are only ever placed in request headers and in-memory URLs; they are
//! never written to logs or error strings.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tokio::process::Command;

/// Topic/description marker used to recognise n7ssh vault repos on the host.
pub const N7SSH_TOPIC: &str = "n7ssh-vault";
pub const N7SSH_DESC: &str = "n7ssh vault - encrypted SSH/SFTP inventory";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitProvider {
    GitHub,
    GitLab,
}

impl GitProvider {
    pub fn label(self) -> &'static str {
        match self {
            Self::GitHub => "GitHub",
            Self::GitLab => "GitLab",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }

    pub fn from_slug(s: &str) -> Self {
        match s {
            "gitlab" => Self::GitLab,
            _ => Self::GitHub,
        }
    }

    pub fn cycle(self, dir: i32) -> Self {
        let all = [Self::GitHub, Self::GitLab];
        let idx = all.iter().position(|p| *p == self).unwrap_or(0) as i32;
        let next = (idx + dir).rem_euclid(all.len() as i32) as usize;
        all[next]
    }

    fn api_base(self) -> &'static str {
        match self {
            Self::GitHub => "https://api.github.com",
            Self::GitLab => "https://gitlab.com/api/v4",
        }
    }

    pub fn token_help_url(self) -> &'static str {
        match self {
            Self::GitHub => "https://github.com/settings/tokens (scope: repo)",
            Self::GitLab => "https://gitlab.com/-/user_settings/personal_access_tokens (scope: api)",
        }
    }

    /// HTTPS clone URL with the token embedded for passwordless push/pull.
    pub fn auth_https_url(self, clean_https: &str, token: &str) -> String {
        let user = match self {
            Self::GitHub => "x-access-token",
            Self::GitLab => "oauth2",
        };
        match clean_https.strip_prefix("https://") {
            Some(rest) => format!("https://{user}:{token}@{rest}"),
            None => clean_https.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRepo {
    /// `owner/name` (GitHub) or `group/path` (GitLab).
    pub full_name: String,
    pub name: String,
    pub private: bool,
    pub description: String,
    /// Clean HTTPS clone URL (no credentials).
    pub https_url: String,
    pub ssh_url: String,
    /// True when the repo carries the n7ssh topic/description marker.
    pub is_n7ssh: bool,
}

async fn http(provider: GitProvider, method: &str, url: &str, token: &str, body: Option<String>) -> Result<(u16, String)> {
    let mut cmd = Command::new("curl");
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: never flash a console
    cmd.args(["-sS", "--max-time", "25", "--connect-timeout", "10", "-X", method, url]);
    match provider {
        GitProvider::GitHub => {
            cmd.args(["-H", &format!("Authorization: Bearer {token}")]);
            cmd.args(["-H", "Accept: application/vnd.github+json"]);
            cmd.args(["-H", "User-Agent: n7ssh"]);
        }
        GitProvider::GitLab => {
            cmd.args(["-H", &format!("PRIVATE-TOKEN: {token}")]);
        }
    }
    if let Some(b) = body {
        cmd.args(["-H", "Content-Type: application/json", "-d", &b]);
    }
    // Append the HTTP status code on its own final line.
    cmd.args(["-w", "\n%{http_code}"]);
    let out = cmd
        .output()
        .await
        .context("failed to run curl (is curl installed?)")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("network request failed: {}", stderr.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body_text, code_str) = text
        .rsplit_once('\n')
        .map(|(b, c)| (b.to_string(), c.trim().to_string()))
        .unwrap_or_else(|| (text.clone(), String::new()));
    let code: u16 = code_str.parse().context("curl returned no HTTP status")?;
    Ok((code, body_text))
}

fn api_error(default: &str, body: &str) -> anyhow::Error {
    let parsed = serde_json::from_str::<Value>(body).ok();
    let msg = parsed
        .as_ref()
        .and_then(|v| v.get("message"))
        .map(|m| match m {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
    anyhow::anyhow!("{}", msg.filter(|m| !m.is_empty()).unwrap_or_else(|| default.to_string()))
}

/// Validates a token and returns the authenticated account username.
pub async fn validate_token(provider: GitProvider, token: &str) -> Result<String> {
    let url = match provider {
        GitProvider::GitHub => format!("{}/user", provider.api_base()),
        GitProvider::GitLab => format!("{}/user", provider.api_base()),
    };
    let (code, body) = http(provider, "GET", &url, token, None).await?;
    match code {
        200 => {
            let v: Value = serde_json::from_str(&body).context("bad provider response")?;
            let login = match provider {
                GitProvider::GitHub => v.get("login").and_then(Value::as_str),
                GitProvider::GitLab => v.get("username").and_then(Value::as_str),
            };
            login
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("provider did not return a username"))
        }
        401 | 403 => bail!("token rejected (check it at {})", provider.token_help_url()),
        _ => Err(api_error("token validation failed", &body)),
    }
}

/// Lists repositories the token can see (owned/collaborating), newest first.
pub async fn list_repos(provider: GitProvider, token: &str) -> Result<Vec<RemoteRepo>> {
    let url = match provider {
        GitProvider::GitHub => format!(
            "{}/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member",
            provider.api_base()
        ),
        GitProvider::GitLab => format!(
            "{}/projects?membership=true&per_page=100&order_by=last_activity_at",
            provider.api_base()
        ),
    };
    let (code, body) = http(provider, "GET", &url, token, None).await?;
    match code {
        200 => parse_repos(provider, &body).context("parsing repository list"),
        401 | 403 => bail!("token rejected while listing repositories"),
        _ => Err(api_error("failed to list repositories", &body)),
    }
}

/// Creates a new ALWAYS-private repository marked as an n7ssh vault.
pub async fn create_private_repo(provider: GitProvider, token: &str, name: &str) -> Result<RemoteRepo> {
    let name = name.trim();
    if name.is_empty() {
        bail!("repository name cannot be empty");
    }
    let url = match provider {
        GitProvider::GitHub => format!("{}/user/repos", provider.api_base()),
        GitProvider::GitLab => format!("{}/projects", provider.api_base()),
    };
    let body = match provider {
        GitProvider::GitHub => serde_json::json!({
            "name": name,
            "private": true,
            "description": N7SSH_DESC,
            "auto_init": false,
        })
        .to_string(),
        GitProvider::GitLab => serde_json::json!({
            "name": name,
            "visibility": "private",
            "description": N7SSH_DESC,
            "initialize_with_readme": false,
        })
        .to_string(),
    };
    let (code, text) = http(provider, "POST", &url, token, Some(body)).await?;
    let mut repos = match code {
        200 | 201 => parse_repos(provider, &format!("[{text}]"))?,
        401 | 403 => bail!("token lacks permission to create repositories"),
        422 => return Err(api_error("repository name is taken or invalid", &text)),
        _ => return Err(api_error("failed to create repository", &text)),
    };
    let Some(repo) = repos.pop() else {
        bail!("provider returned an empty repository object");
    };
    // Best-effort topic so the repo is recognisable in future listings.
    if provider == GitProvider::GitHub {
        let topics_url = format!("{}/repos/{}/topics", provider.api_base(), repo.full_name);
        let topics = serde_json::json!({ "names": [N7SSH_TOPIC] }).to_string();
        let _ = http(provider, "PUT", &topics_url, token, Some(topics)).await;
    }
    Ok(repo)
}

fn is_n7ssh_repo(description: &str, topics: &[String]) -> bool {
    topics.iter().any(|t| t == N7SSH_TOPIC)
        || description.to_ascii_lowercase().contains("n7ssh")
}

fn topics_of(v: &Value) -> Vec<String> {
    v.get("topics")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Pure parser split out for unit tests. Accepts a JSON array of repo objects.
pub fn parse_repos(provider: GitProvider, body: &str) -> Result<Vec<RemoteRepo>> {
    let v: Value = serde_json::from_str(body)?;
    let arr = v.as_array().context("expected a JSON array of repositories")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let repo = match provider {
            GitProvider::GitHub => {
                let full = item.get("full_name").and_then(Value::as_str).unwrap_or_default();
                let desc = item.get("description").and_then(Value::as_str).unwrap_or_default();
                RemoteRepo {
                    full_name: full.to_string(),
                    name: item.get("name").and_then(Value::as_str).unwrap_or(full).to_string(),
                    private: item.get("private").and_then(Value::as_bool).unwrap_or(false),
                    description: desc.to_string(),
                    https_url: item.get("clone_url").and_then(Value::as_str).unwrap_or_default().to_string(),
                    ssh_url: item.get("ssh_url").and_then(Value::as_str).unwrap_or_default().to_string(),
                    is_n7ssh: is_n7ssh_repo(desc, &topics_of(item)),
                }
            }
            GitProvider::GitLab => {
                let full = item.get("path_with_namespace").and_then(Value::as_str).unwrap_or_default();
                let desc = item.get("description").and_then(Value::as_str).unwrap_or_default();
                RemoteRepo {
                    full_name: full.to_string(),
                    name: item.get("name").and_then(Value::as_str).unwrap_or(full).to_string(),
                    private: item.get("visibility").and_then(Value::as_str) == Some("private"),
                    description: desc.to_string(),
                    https_url: item.get("http_url_to_repo").and_then(Value::as_str).unwrap_or_default().to_string(),
                    ssh_url: item.get("ssh_url_to_repo").and_then(Value::as_str).unwrap_or_default().to_string(),
                    is_n7ssh: is_n7ssh_repo(desc, &topics_of(item)),
                }
            }
        };
        if !repo.full_name.is_empty() && !repo.https_url.is_empty() {
            out.push(repo);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_token_in_https_url_per_provider() {
        let clean = "https://github.com/alice/vault.git";
        assert_eq!(
            GitProvider::GitHub.auth_https_url(clean, "ghp_secret"),
            "https://x-access-token:ghp_secret@github.com/alice/vault.git"
        );
        let gl = "https://gitlab.com/alice/vault.git";
        assert_eq!(
            GitProvider::GitLab.auth_https_url(gl, "glpat-1"),
            "https://oauth2:glpat-1@gitlab.com/alice/vault.git"
        );
        // Non-https URLs pass through untouched (no token leak into ssh URLs).
        assert_eq!(GitProvider::GitHub.auth_https_url("git@github.com:a/b.git", "t"), "git@github.com:a/b.git");
    }

    #[test]
    fn parses_github_repos_and_marks_n7ssh() {
        let body = r#"[
            {"name":"notes","full_name":"alice/notes","private":true,"description":"stuff",
             "clone_url":"https://github.com/alice/notes.git","ssh_url":"git@github.com:alice/notes.git","topics":[]},
            {"name":"n7-vault","full_name":"alice/n7-vault","private":true,
             "description":"n7ssh vault - encrypted SSH/SFTP inventory",
             "clone_url":"https://github.com/alice/n7-vault.git","ssh_url":"git@github.com:alice/n7-vault.git",
             "topics":["n7ssh-vault"]}
        ]"#;
        let repos = parse_repos(GitProvider::GitHub, body).unwrap();
        assert_eq!(repos.len(), 2);
        assert!(!repos[0].is_n7ssh);
        assert!(repos[1].is_n7ssh);
        assert!(repos[1].private);
        assert_eq!(repos[1].https_url, "https://github.com/alice/n7-vault.git");
    }

    #[test]
    fn parses_gitlab_projects() {
        let body = r#"[
            {"name":"Vault","path_with_namespace":"alice/vault","visibility":"private",
             "description":"n7ssh vault","topics":null,
             "http_url_to_repo":"https://gitlab.com/alice/vault.git","ssh_url_to_repo":"git@gitlab.com:alice/vault.git"},
            {"name":"pub","path_with_namespace":"alice/pub","visibility":"public","description":"",
             "http_url_to_repo":"https://gitlab.com/alice/pub.git","ssh_url_to_repo":"git@gitlab.com:alice/pub.git"}
        ]"#;
        let repos = parse_repos(GitProvider::GitLab, body).unwrap();
        assert_eq!(repos.len(), 2);
        assert!(repos[0].is_n7ssh && repos[0].private);
        assert!(!repos[1].is_n7ssh && !repos[1].private);
        assert_eq!(repos[0].full_name, "alice/vault");
    }

    #[test]
    fn provider_cycling_wraps() {
        assert_eq!(GitProvider::GitHub.cycle(1), GitProvider::GitLab);
        assert_eq!(GitProvider::GitHub.cycle(-1), GitProvider::GitLab);
        assert_eq!(GitProvider::GitLab.cycle(1), GitProvider::GitHub);
        assert_eq!(GitProvider::from_slug("gitlab"), GitProvider::GitLab);
        assert_eq!(GitProvider::from_slug("github"), GitProvider::GitHub);
        assert_eq!(GitProvider::from_slug(""), GitProvider::GitHub);
    }
}
