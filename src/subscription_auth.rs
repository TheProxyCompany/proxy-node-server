//! Local subscription credential detection for OpenCode Go and Google Antigravity.
//!
//! - **OpenCode Go**: Reads local OpenCode CLI credentials from
//!   `$OPENCODE_DATA_DIR/auth.json`, `$XDG_DATA_HOME/opencode/auth.json`,
//!   `~/.local/share/opencode/auth.json`, or `OPENCODE_GO_API_KEY` / `OPENCODE_API_KEY`
//!   and supports querying OpenCode Go's direct inference and usage endpoints.
//! - **Antigravity**: Detects local Antigravity IDE / CLI sign-in state for native
//!   harness dispatch (`use_own_subscription: true`). Antigravity tokens are never
//!   replayed outside Google's native client.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_OPENCODE_GO_BASE_URL: &str = "https://opencode.ai/inference/go/v1";
pub const DEFAULT_OPENCODE_GO_USAGE_URL: &str = "https://opencode.ai/inference/go/v1/usage";

const TOKEN_EXPIRY_SKEW_SECS: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenCodeGoCredentialKind {
    ApiKey,
    OAuth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCodeGoCredential {
    pub token: String,
    pub kind: OpenCodeGoCredentialKind,
    pub expires_at_unix: Option<i64>,
    pub has_refresh_token: bool,
}

impl OpenCodeGoCredential {
    pub fn is_expired_with_skew(&self, skew_secs: i64) -> bool {
        let Some(exp) = self.expires_at_unix else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        now + skew_secs >= exp
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeGoUsageWindow {
    pub status: String,
    pub percent: u8,
    #[serde(default, rename = "resetsAt")]
    pub resets_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeGoUsage {
    #[serde(default)]
    pub rolling: Option<OpenCodeGoUsageWindow>,
    #[serde(default)]
    pub weekly: Option<OpenCodeGoUsageWindow>,
    #[serde(default)]
    pub monthly: Option<OpenCodeGoUsageWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityAuthSource {
    None,
    GeminiAntigravity,
    AntigravityHome,
    AppSupport,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityAuthStatus {
    pub signed_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_email: Option<String>,
    pub source: AntigravityAuthSource,
}

impl Default for AntigravityAuthStatus {
    fn default() -> Self {
        Self {
            signed_in: false,
            account_email: None,
            source: AntigravityAuthSource::None,
        }
    }
}

fn env_var_non_empty(env: &BTreeMap<String, String>, name: &str) -> Option<String> {
    env.get(name)
        .cloned()
        .or_else(|| std::env::var(name).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn resolve_home_dir(env: &BTreeMap<String, String>) -> Option<PathBuf> {
    env_var_non_empty(env, "HOME").map(PathBuf::from)
}

/// Resolve the local OpenCode data directory containing `auth.json`.
pub fn resolve_opencode_data_dir(
    explicit_data_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    if let Some(dir) = explicit_data_dir {
        return Some(dir.to_path_buf());
    }
    if let Some(dir) = env_var_non_empty(env, "OPENCODE_DATA_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = env_var_non_empty(env, "XDG_DATA_HOME") {
        return Some(PathBuf::from(xdg).join("opencode"));
    }
    resolve_home_dir(env).map(|home| home.join(".local").join("share").join("opencode"))
}

fn normalize_unix_secs(raw: i64) -> i64 {
    if raw > 1_000_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

fn parse_opencode_entry(entry: &Value) -> Option<OpenCodeGoCredential> {
    let obj = entry.as_object()?;
    let entry_type = obj
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());

    if entry_type.as_deref() == Some("oauth") {
        let access = obj
            .get("access")
            .or_else(|| obj.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let has_refresh = obj
            .get("refresh")
            .or_else(|| obj.get("refresh_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let expires_at_unix = obj
            .get("expires")
            .or_else(|| obj.get("expires_at"))
            .and_then(Value::as_i64)
            .map(normalize_unix_secs);
        return Some(OpenCodeGoCredential {
            token: access.to_string(),
            kind: OpenCodeGoCredentialKind::OAuth,
            expires_at_unix,
            has_refresh_token: has_refresh,
        });
    }

    let api_key = obj
        .get("key")
        .or_else(|| obj.get("apiKey"))
        .or_else(|| obj.get("api_key"))
        .or_else(|| obj.get("token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    Some(OpenCodeGoCredential {
        token: api_key.to_string(),
        kind: OpenCodeGoCredentialKind::ApiKey,
        expires_at_unix: None,
        has_refresh_token: false,
    })
}

/// Parse OpenCode's `auth.json` payload for an `opencode-go` or `opencode` credential.
pub fn parse_opencode_auth_json(bytes: &[u8]) -> Option<OpenCodeGoCredential> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let map = doc.as_object()?;
    for key in ["opencode-go", "opencode"] {
        if let Some(entry) = map.get(key) {
            if let Some(cred) = parse_opencode_entry(entry) {
                return Some(cred);
            }
        }
    }
    None
}

/// Read the local OpenCode Go credential from environment variables or `auth.json`.
pub fn read_local_opencode_go_credential(
    explicit_data_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Option<OpenCodeGoCredential> {
    if explicit_data_dir.is_none() {
        for var in ["OPENCODE_GO_API_KEY", "OPENCODE_API_KEY"] {
            if let Some(token) = env_var_non_empty(env, var) {
                return Some(OpenCodeGoCredential {
                    token,
                    kind: OpenCodeGoCredentialKind::ApiKey,
                    expires_at_unix: None,
                    has_refresh_token: false,
                });
            }
        }
    }

    let data_dir = resolve_opencode_data_dir(explicit_data_dir, env)?;
    let auth_path = data_dir.join("auth.json");
    let raw = std::fs::read(&auth_path).ok()?;
    parse_opencode_auth_json(&raw)
}

/// Returns true when local OpenCode Go credentials exist and are not expired without refresh.
pub fn has_live_opencode_go_auth(
    explicit_data_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> bool {
    let Some(cred) = read_local_opencode_go_credential(explicit_data_dir, env) else {
        return false;
    };
    !cred.is_expired_with_skew(TOKEN_EXPIRY_SKEW_SECS) || cred.has_refresh_token
}

/// Fetch OpenCode Go usage meters (`rolling`, `weekly`, `monthly`) from `opencode.ai/inference/go/v1/usage`.
pub async fn fetch_opencode_go_usage(
    http: &reqwest::Client,
    token: &str,
) -> Result<OpenCodeGoUsage, String> {
    let response = http
        .get(DEFAULT_OPENCODE_GO_USAGE_URL)
        .header("Authorization", format!("Bearer {}", token.trim()))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|err| format!("OpenCode Go usage request failed: {err}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err("OpenCode Go credentials were rejected (HTTP 401)".to_string());
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(
            "OpenCode key is not covered by an active OpenCode Go subscription (HTTP 403)"
                .to_string(),
        );
    }
    if !status.is_success() {
        return Err(format!(
            "OpenCode Go usage request failed with HTTP {}",
            status.as_u16()
        ));
    }
    let payload: Value = response
        .json()
        .await
        .map_err(|err| format!("OpenCode Go usage response was invalid JSON: {err}"))?;
    let usage_value = payload.get("usage").cloned().unwrap_or(payload);
    serde_json::from_value(usage_value)
        .map_err(|err| format!("OpenCode Go usage payload could not be decoded: {err}"))
}

/// Resolve the local Antigravity config directory (`$ANTIGRAVITY_HOME` or `~/.gemini/antigravity`).
pub fn resolve_antigravity_home(
    explicit_home: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    if let Some(dir) = explicit_home {
        return Some(dir.to_path_buf());
    }
    if let Some(dir) = env_var_non_empty(env, "ANTIGRAVITY_HOME") {
        return Some(PathBuf::from(dir));
    }
    resolve_home_dir(env).map(|home| home.join(".gemini").join("antigravity"))
}

fn json_has_non_empty_string(value: &Value, keys: &[&str]) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    keys.iter().any(|key| {
        obj.get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    })
}

fn extract_email_from_json(value: &Value) -> Option<String> {
    let obj = value.as_object()?;
    for key in ["active", "email", "account_email", "accountEmail"] {
        if let Some(email) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.contains('@'))
        {
            return Some(email.to_string());
        }
    }
    None
}

fn check_antigravity_dir(
    dir: &Path,
    source: AntigravityAuthSource,
) -> Option<AntigravityAuthStatus> {
    let accounts_email = std::fs::read(dir.join("google_accounts.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|val| extract_email_from_json(&val));

    for filename in ["oauth_creds.json", "auth.json", "credentials.json"] {
        if let Ok(bytes) = std::fs::read(dir.join(filename)) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                let has_token = json_has_non_empty_string(
                    &val,
                    &[
                        "access_token",
                        "refresh_token",
                        "id_token",
                        "token",
                        "accessToken",
                        "refreshToken",
                    ],
                ) || val.get("tokens").is_some_and(|t| {
                    json_has_non_empty_string(t, &["access_token", "refresh_token", "id_token"])
                });
                if has_token {
                    let email = extract_email_from_json(&val).or(accounts_email);
                    return Some(AntigravityAuthStatus {
                        signed_in: true,
                        account_email: email,
                        source,
                    });
                }
            }
        }
    }

    if let Some(email) = accounts_email {
        return Some(AntigravityAuthStatus {
            signed_in: true,
            account_email: Some(email),
            source,
        });
    }

    None
}

#[cfg(all(target_os = "macos", feature = "sqlite"))]
fn check_antigravity_macos_app_support(home: &Path) -> Option<AntigravityAuthStatus> {
    let db_path = home
        .join("Library")
        .join("Application Support")
        .join("Antigravity")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    if !db_path.is_file() {
        return None;
    }
    let conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let mut stmt = conn
        .prepare("SELECT value FROM ItemTable WHERE key = 'antigravityAuthStatus' LIMIT 1")
        .ok()?;
    let raw: String = stmt.query_row([], |row| row.get(0)).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "{}" {
        return None;
    }
    let parsed = serde_json::from_str::<Value>(trimmed).ok();
    let email = parsed.as_ref().and_then(extract_email_from_json);
    let signed_in = parsed
        .as_ref()
        .map(|val| {
            val.get("apiKey")
                .or_else(|| val.get("accessToken"))
                .or_else(|| val.get("name"))
                .or_else(|| val.get("email"))
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
        })
        .unwrap_or(false);
    signed_in.then_some(AntigravityAuthStatus {
        signed_in: true,
        account_email: email,
        source: AntigravityAuthSource::AppSupport,
    })
}

/// Detect local Google Antigravity sign-in state without replaying raw OAuth tokens.
pub fn read_local_antigravity_auth(
    explicit_home: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> AntigravityAuthStatus {
    if let Some(dir) = resolve_antigravity_home(explicit_home, env) {
        if let Some(status) = check_antigravity_dir(&dir, AntigravityAuthSource::GeminiAntigravity)
        {
            return status;
        }
    }

    if explicit_home.is_none() {
        if let Some(home) = resolve_home_dir(env) {
            let dot_antigravity = home.join(".antigravity");
            if let Some(status) =
                check_antigravity_dir(&dot_antigravity, AntigravityAuthSource::AntigravityHome)
            {
                return status;
            }
            #[cfg(all(target_os = "macos", feature = "sqlite"))]
            if let Some(status) = check_antigravity_macos_app_support(&home) {
                return status;
            }
        }
    }

    AntigravityAuthStatus::default()
}

/// Returns true when local Google Antigravity sign-in state is detected.
pub fn has_live_antigravity_auth(
    explicit_home: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> bool {
    read_local_antigravity_auth(explicit_home, env).signed_in
}
