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
    if let Ok(dir) = std::env::var("CODEX_HOME") {
        if !dir.trim().is_empty() {
            return Some(PathBuf::from(dir.trim()));
        }
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".codex"))
}

pub fn has_live_codex_oauth(codex_home: Option<&Path>) -> bool {
    read_local_codex_oauth_token(codex_home).is_some_and(|token| token.is_live())
}

pub fn read_local_codex_oauth_token(codex_home: Option<&Path>) -> Option<CodexOAuthToken> {
    let dir = resolve_codex_home(codex_home)?;
    if let Some(token) = std::fs::read(dir.join("auth.json"))
        .ok()
        .and_then(|b| parse_codex_auth_json(&b))
    {
        return Some(token);
    }
    #[cfg(target_os = "macos")]
    if codex_home.is_none() && std::env::var_os("CODEX_HOME").is_none() {
        return read_macos_keychain_codex_auth();
    }
    None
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
