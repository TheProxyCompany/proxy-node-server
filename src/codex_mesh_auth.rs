//! Read-only local Codex OAuth token extraction and single-writer refresh coalescing.
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

pub(crate) const TOKEN_REFRESH_SKEW_SECS: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexCredentialsStoreMode {
    Auto,
    File,
    Keyring,
    Ephemeral,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexOAuthToken {
    pub access_token: String,
    pub account_id: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub has_refresh_token: bool,
}

impl CodexOAuthToken {
    pub fn is_expired_with_skew(&self, skew_secs: i64) -> bool {
        let Some(exp) = self.expires_at_unix else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        exp <= now + skew_secs
    }

    pub fn is_live(&self) -> bool {
        !self.access_token.trim().is_empty()
            && (!self.is_expired_with_skew(0) || self.has_refresh_token)
    }
}

pub fn resolve_codex_home(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
    }
    if let Ok(dir) = std::env::var("CODEX_HOME")
        && !dir.trim().is_empty()
    {
        return Some(PathBuf::from(dir.trim()));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".codex"))
}

pub fn read_codex_credentials_store_mode(codex_dir: &Path) -> CodexCredentialsStoreMode {
    let Ok(raw) = std::fs::read_to_string(codex_dir.join("config.toml")) else {
        return CodexCredentialsStoreMode::Auto;
    };
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            break;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim() != "cli_auth_credentials_store" {
            continue;
        }
        let unquoted = val.trim().trim_matches('"').trim_matches('\'');
        return match unquoted.to_ascii_lowercase().as_str() {
            "file" => CodexCredentialsStoreMode::File,
            "keyring" | "keychain" => CodexCredentialsStoreMode::Keyring,
            "ephemeral" => CodexCredentialsStoreMode::Ephemeral,
            _ => CodexCredentialsStoreMode::Auto,
        };
    }
    CodexCredentialsStoreMode::Auto
}

pub fn has_live_codex_oauth(codex_home: Option<&Path>) -> bool {
    read_local_codex_oauth_token(codex_home).is_some_and(|token| token.is_live())
}

pub fn read_local_codex_oauth_token(codex_home: Option<&Path>) -> Option<CodexOAuthToken> {
    let allow_keychain = codex_home.is_none()
        && std::env::var_os("CODEX_HOME").is_none_or(|v| v.is_empty())
        && is_os_default_home();
    read_codex_oauth_token_with_keychain_reader(codex_home, allow_keychain, || {
        #[cfg(target_os = "macos")]
        {
            read_macos_keychain_codex_auth()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    })
}

pub fn read_codex_oauth_token_with_keychain_reader<K>(
    codex_home: Option<&Path>,
    allow_keychain: bool,
    read_keychain: K,
) -> Option<CodexOAuthToken>
where
    K: FnOnce() -> Option<CodexOAuthToken>,
{
    let dir = resolve_codex_home(codex_home)?;
    let mode = read_codex_credentials_store_mode(&dir);
    let read_file = || {
        std::fs::read(dir.join("auth.json"))
            .ok()
            .and_then(|b| parse_codex_auth_json(&b))
    };
    match mode {
        CodexCredentialsStoreMode::Ephemeral => None,
        CodexCredentialsStoreMode::File => read_file(),
        CodexCredentialsStoreMode::Keyring => allow_keychain.then(read_keychain).flatten(),
        CodexCredentialsStoreMode::Auto => {
            let file_tok = read_file();
            if !allow_keychain {
                return file_tok;
            }
            let kc_tok = read_keychain();
            select_auto_store_token(file_tok, kc_tok)
        }
    }
}

fn select_auto_store_token(
    file_tok: Option<CodexOAuthToken>,
    kc_tok: Option<CodexOAuthToken>,
) -> Option<CodexOAuthToken> {
    match (file_tok, kc_tok) {
        (None, kc) => kc,
        (Some(f), None) => Some(f),
        (Some(f), Some(k)) => {
            if let (Some(fa), Some(ka)) = (&f.account_id, &k.account_id)
                && fa != ka
            {
                return Some(f);
            }
            let rank = |t: &CodexOAuthToken| {
                (
                    !t.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS),
                    t.is_live(),
                    t.expires_at_unix.unwrap_or(i64::MIN),
                )
            };
            if rank(&k) >= rank(&f) {
                Some(k)
            } else {
                Some(f)
            }
        }
    }
}

fn is_os_default_home() -> bool {
    let Some(env_home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return false;
    };
    #[cfg(unix)]
    unsafe {
        let pwd = libc::getpwuid(libc::getuid());
        if !pwd.is_null() && !(*pwd).pw_dir.is_null() {
            let os_home = std::ffi::CStr::from_ptr((*pwd).pw_dir);
            let os_str =
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(os_home.to_bytes());
            return Path::new(&env_home) == Path::new(os_str);
        }
    }
    true
}

pub fn parse_codex_auth_json(bytes: &[u8]) -> Option<CodexOAuthToken> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let tokens = value.get("tokens")?.as_object()?;
    let access_token = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let has_refresh_token = tokens
        .get("refresh_token")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let id_token = tokens.get("id_token").and_then(Value::as_str);
    let account_id = tokens
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| jwt_account_id(&access_token))
        .or_else(|| id_token.and_then(jwt_account_id));
    let expires_at_unix = decode_jwt_payload(&access_token).and_then(|v| v.get("exp")?.as_i64());
    Some(CodexOAuthToken {
        access_token,
        account_id,
        expires_at_unix,
        has_refresh_token,
    })
}

fn decode_jwt_payload(jwt: &str) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD
        .decode(jwt.split('.').nth(1)?.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_account_id(jwt: &str) -> Option<String> {
    decode_jwt_payload(jwt)?
        .pointer("/https:~1~1api.openai.com~1auth/chatgpt_account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_codex_auth() -> Option<CodexOAuthToken> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "Codex Auth", "-w"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| parse_codex_auth_json(output.stdout.trim_ascii()))
        .flatten()
}

#[derive(Default)]
pub struct CodexRefreshCoordinator {
    lock: AsyncMutex<()>,
}

impl CodexRefreshCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn refresh_once<F>(
        &self,
        codex_home: Option<&Path>,
        failed_access_token: Option<&str>,
        refresh_fn: F,
    ) -> Result<CodexOAuthToken, String>
    where
        F: FnOnce() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
    {
        self.refresh_once_with_reader(
            || read_local_codex_oauth_token(codex_home),
            failed_access_token,
            refresh_fn,
        )
        .await
    }

    pub async fn refresh_once_with_reader<R, F>(
        &self,
        read_token: R,
        failed_access_token: Option<&str>,
        refresh_fn: F,
    ) -> Result<CodexOAuthToken, String>
    where
        R: Fn() -> Option<CodexOAuthToken>,
        F: FnOnce() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
    {
        let _guard = self.lock.lock().await;
        if let Some(current) = read_token() {
            let rotated =
                failed_access_token.is_some_and(|f| !f.is_empty() && current.access_token != f);
            if (rotated || failed_access_token.is_none())
                && !current.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS)
            {
                return Ok(current);
            }
        }
        refresh_fn().await?;
        read_token().ok_or_else(|| "Codex OAuth credentials unavailable after refresh".to_string())
    }
}

const DEFAULT_CODEX_OAUTH_ISSUER: &str = "https://auth.openai.com";
const DEFAULT_CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

pub fn shared_codex_refresh_coordinator() -> &'static CodexRefreshCoordinator {
    static COORDINATOR: std::sync::OnceLock<CodexRefreshCoordinator> = std::sync::OnceLock::new();
    COORDINATOR.get_or_init(CodexRefreshCoordinator::new)
}

fn validate_oauth_issuer(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.eq_ignore_ascii_case("auth.openai.com") {
        return None;
    }
    Some(trimmed.to_string())
}

fn format_rfc3339_utc_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn atomic_write_auth_json(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .ok_or_else(|| "Codex auth.json has no parent directory".to_string())?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".auth.json.tmp.{pid}.{nanos}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to persist refreshed Codex auth.json: {err}"
        ));
    }
    Ok(())
}

/// Refresh the local Codex OAuth access token directly against OpenAI's OAuth
/// token endpoint and atomically persist the updated `auth.json` with 0600 mode.
pub async fn refresh_local_codex_oauth_token(
    http: &reqwest::Client,
    codex_home: Option<&Path>,
) -> Result<CodexOAuthToken, String> {
    let dir = resolve_codex_home(codex_home)
        .ok_or_else(|| "Unable to resolve CODEX_HOME for OAuth refresh".to_string())?;
    let auth_path = dir.join("auth.json");
    let raw = std::fs::read(&auth_path)
        .map_err(|_| "Local Codex auth.json is unavailable for OAuth refresh".to_string())?;
    let mut doc: Value = serde_json::from_slice(&raw)
        .map_err(|_| "Local Codex auth.json is malformed".to_string())?;

    let (refresh_token, issuer, client_id) = {
        let tokens = doc
            .get("tokens")
            .and_then(Value::as_object)
            .ok_or_else(|| "Local Codex auth.json has no tokens object".to_string())?;
        let refresh_token = tokens
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Local Codex auth.json has no refresh_token".to_string())?
            .to_string();
        let provenance = tokens.get("oauth_provenance").and_then(Value::as_object);
        let issuer = provenance
            .and_then(|p| p.get("issuer"))
            .and_then(Value::as_str)
            .and_then(validate_oauth_issuer)
            .unwrap_or_else(|| DEFAULT_CODEX_OAUTH_ISSUER.to_string());
        let jwt_client_id = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .and_then(decode_jwt_payload)
            .and_then(|v| {
                v.get("client_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        let client_id = provenance
            .and_then(|p| p.get("client_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(jwt_client_id)
            .unwrap_or_else(|| DEFAULT_CODEX_OAUTH_CLIENT_ID.to_string());
        (refresh_token, issuer, client_id)
    };

    let token_url = format!("{issuer}/oauth/token");
    let body = serde_json::json!({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
    });
    let response = http
        .post(&token_url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|_| "Codex OAuth token refresh request failed".to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "Codex OAuth token refresh rejected with HTTP {}",
            status.as_u16()
        ));
    }
    let payload: Value = response
        .json()
        .await
        .map_err(|_| "Codex OAuth token refresh returned invalid JSON".to_string())?;
    let new_access = payload
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Codex OAuth token refresh response missing access_token".to_string())?
        .to_string();
    let new_refresh = payload
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let new_id = payload
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(tokens) = doc.get_mut("tokens").and_then(Value::as_object_mut) {
        tokens.insert("access_token".to_string(), Value::String(new_access));
        if let Some(rt) = new_refresh {
            tokens.insert("refresh_token".to_string(), Value::String(rt));
        }
        if let Some(id_tok) = new_id {
            tokens.insert("id_token".to_string(), Value::String(id_tok));
        }
    }
    if let Some(root_obj) = doc.as_object_mut() {
        root_obj.insert(
            "last_refresh".to_string(),
            Value::String(format_rfc3339_utc_now()),
        );
    }

    let serialized = serde_json::to_vec_pretty(&doc)
        .map_err(|_| "Failed to serialize refreshed Codex auth.json".to_string())?;
    atomic_write_auth_json(&auth_path, &serialized)?;
    parse_codex_auth_json(&serialized)
        .ok_or_else(|| "Refreshed Codex auth.json could not be parsed".to_string())
}
