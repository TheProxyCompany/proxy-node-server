//! Local Codex OAuth token extraction and single-writer refresh coalescing.
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

#[path = "codex_mesh_auth_refresh.rs"]
mod refresh;

pub use refresh::refresh_local_codex_oauth_token;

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

pub(crate) fn allow_keychain_for(codex_home: Option<&Path>) -> bool {
    codex_home.is_none()
        && std::env::var_os("CODEX_HOME").is_none_or(|v| v.is_empty())
        && is_os_default_home()
}

pub fn has_live_codex_oauth(codex_home: Option<&Path>) -> bool {
    read_local_codex_oauth_token(codex_home).is_some_and(|token| token.is_live())
}

pub fn read_local_codex_oauth_token(codex_home: Option<&Path>) -> Option<CodexOAuthToken> {
    let allow_keychain = allow_keychain_for(codex_home);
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

pub(crate) fn select_auto_store_prefers_keychain(
    file_tok: &CodexOAuthToken,
    kc_tok: &CodexOAuthToken,
) -> bool {
    if let (Some(fa), Some(ka)) = (&file_tok.account_id, &kc_tok.account_id)
        && fa != ka
    {
        return false;
    }
    let rank = |t: &CodexOAuthToken| {
        (
            !t.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS),
            t.is_live(),
            t.expires_at_unix.unwrap_or(i64::MIN),
        )
    };
    rank(kc_tok) >= rank(file_tok)
}

fn select_auto_store_token(
    file_tok: Option<CodexOAuthToken>,
    kc_tok: Option<CodexOAuthToken>,
) -> Option<CodexOAuthToken> {
    match (file_tok, kc_tok) {
        (None, kc) => kc,
        (Some(f), None) => Some(f),
        (Some(f), Some(k)) => {
            if select_auto_store_prefers_keychain(&f, &k) {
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

pub(crate) fn decode_jwt_payload(jwt: &str) -> Option<Value> {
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
pub(crate) fn read_macos_keychain_codex_auth_raw() -> Option<Vec<u8>> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "Codex Auth", "-w"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let trimmed = output.stdout.trim_ascii();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with(b"{") {
        return Some(trimmed.to_vec());
    }
    decode_ascii_hex(trimmed).or_else(|| Some(trimmed.to_vec()))
}

#[cfg(target_os = "macos")]
fn decode_ascii_hex(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_codex_auth() -> Option<CodexOAuthToken> {
    read_macos_keychain_codex_auth_raw().and_then(|b| parse_codex_auth_json(&b))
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

pub fn shared_codex_refresh_coordinator() -> &'static CodexRefreshCoordinator {
    static COORDINATOR: std::sync::OnceLock<CodexRefreshCoordinator> = std::sync::OnceLock::new();
    COORDINATOR.get_or_init(CodexRefreshCoordinator::new)
}
