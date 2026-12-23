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

#[path = "codex_oauth_presence.rs"]
mod presence;
pub use presence::{CodexOAuthPresence, check_live_codex_oauth};

pub fn has_live_codex_oauth(codex_home: Option<&Path>) -> bool {
    check_live_codex_oauth(codex_home) == CodexOAuthPresence::Present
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
enum MacosKeychainQuery {
    Present(Vec<u8>),
    Absent,
    Unknown,
}

#[cfg(target_os = "macos")]
fn drain_pipe_capped(
    pipe: impl std::io::Read + Send + 'static,
    cap: usize,
) -> std::sync::mpsc::Receiver<Option<Vec<u8>>> {
    use std::io::Read;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let complete = pipe.take(cap as u64 + 1).read_to_end(&mut out).is_ok() && out.len() <= cap;
        let _ = sender.send(complete.then_some(out));
    });
    receiver
}

/// Run `/usr/bin/security find-generic-password` with a 2-second deadline and
/// closed stdin so a locked or prompting Keychain cannot hang callers.
/// Only exit status 44 with `errSecItemNotFound` stderr establishes `Absent`;
/// locked keychains, timeouts, signals, and I/O errors return `Unknown`.
#[cfg(target_os = "macos")]
fn query_macos_keychain_generic_password(
    service: &str,
    include_secret: bool,
) -> MacosKeychainQuery {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const SECURITY_EXIT_ITEM_NOT_FOUND: i32 = 44;
    const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(2);
    const KEYCHAIN_CHILD_BUDGET: Duration = Duration::from_millis(1_850);
    const MAX_STDOUT_BYTES: usize = 64 * 1024;
    const MAX_STDERR_BYTES: usize = 1024;

    let started = Instant::now();
    let hard_deadline = started + KEYCHAIN_TIMEOUT;
    let child_deadline = started + KEYCHAIN_CHILD_BUDGET;
    let mut command = Command::new("/usr/bin/security");
    command.args(["find-generic-password", "-s", service]);
    if include_secret {
        command.arg("-w");
    }
    command
        .stdin(Stdio::null())
        .stdout(if include_secret {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());

    let Ok(mut child) = command.spawn() else {
        return MacosKeychainQuery::Unknown;
    };
    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| drain_pipe_capped(pipe, MAX_STDOUT_BYTES));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| drain_pipe_capped(pipe, MAX_STDERR_BYTES));

    let poll_until = |child: &mut Child, deadline: Instant, interval: Duration| {
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Err(_) => break,
                Ok(None) => std::thread::sleep(
                    interval.min(deadline.saturating_duration_since(Instant::now())),
                ),
            }
        }
        None
    };
    let Some(status) = poll_until(&mut child, child_deadline, Duration::from_millis(10)) else {
        let _ = child.kill();
        if poll_until(&mut child, hard_deadline, Duration::from_millis(5)).is_none() {
            std::thread::spawn(move || child.wait());
        }
        return MacosKeychainQuery::Unknown;
    };
    let receive = |pipe: std::sync::mpsc::Receiver<Option<Vec<u8>>>| {
        pipe.recv_timeout(hard_deadline.saturating_duration_since(Instant::now()))
            .ok()
            .flatten()
    };
    let stdout = match stdout_handle.map(receive) {
        Some(Some(bytes)) => bytes,
        Some(None) => return MacosKeychainQuery::Unknown,
        None => Vec::new(),
    };
    let Some(stderr) = stderr_handle.and_then(receive) else {
        return MacosKeychainQuery::Unknown;
    };
    let stderr_text = String::from_utf8_lossy(&stderr);
    if status.success() {
        MacosKeychainQuery::Present(stdout)
    } else if status.code() == Some(SECURITY_EXIT_ITEM_NOT_FOUND)
        && stderr_text.contains("The specified item could not be found in the keychain")
    {
        MacosKeychainQuery::Absent
    } else {
        MacosKeychainQuery::Unknown
    }
}

#[cfg(target_os = "macos")]
pub fn macos_keychain_service_presence(service: &str) -> CodexOAuthPresence {
    match query_macos_keychain_generic_password(service, false) {
        MacosKeychainQuery::Present(_) => CodexOAuthPresence::Present,
        MacosKeychainQuery::Absent => CodexOAuthPresence::Absent,
        MacosKeychainQuery::Unknown => CodexOAuthPresence::Unknown,
    }
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_codex_auth() -> Option<CodexOAuthToken> {
    match query_macos_keychain_generic_password("Codex Auth", true) {
        MacosKeychainQuery::Present(stdout) => parse_codex_auth_json(stdout.trim_ascii()),
        MacosKeychainQuery::Absent | MacosKeychainQuery::Unknown => None,
    }
}

#[derive(Default)]
pub struct CodexRefreshCoordinator {
    lock: AsyncMutex<()>,
}

pub(super) async fn read_owned_token(
    home: Option<&Path>,
) -> Result<Option<CodexOAuthToken>, String> {
    let home = home.map(Path::to_owned);
    tokio::task::spawn_blocking(move || read_local_codex_oauth_token(home.as_deref()))
        .await
        .map_err(|error| format!("Codex credential reader failed: {error}"))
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
            || read_owned_token(codex_home),
            failed_access_token,
            refresh_fn,
        )
        .await
    }

    pub(super) async fn refresh_once_with_reader<R, T, F>(
        &self,
        read_token: R,
        failed_access_token: Option<&str>,
        refresh_fn: F,
    ) -> Result<CodexOAuthToken, String>
    where
        R: Fn() -> T,
        T: Future<Output = Result<Option<CodexOAuthToken>, String>>,
        F: FnOnce() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
    {
        let _guard = self.lock.lock().await;
        if let Some(current) = read_token().await? {
            let rotated =
                failed_access_token.is_some_and(|f| !f.is_empty() && current.access_token != f);
            if (rotated || failed_access_token.is_none())
                && !current.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS)
            {
                return Ok(current);
            }
        }
        refresh_fn().await?;
        #[cfg(target_os = "macos")]
        presence::invalidate();
        read_token()
            .await?
            .ok_or_else(|| "Codex OAuth credentials unavailable after refresh".to_string())
    }
}
