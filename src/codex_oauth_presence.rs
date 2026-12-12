use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexOAuthPresence {
    Present,
    Absent,
    Unknown,
}

pub fn check_live_codex_oauth(codex_home: Option<&Path>) -> CodexOAuthPresence {
    use CodexCredentialsStoreMode::*;
    use CodexOAuthPresence::*;
    let Some(dir) = resolve_codex_home(codex_home) else {
        return Absent;
    };
    let mode = read_codex_credentials_store_mode(&dir);
    if mode == Ephemeral {
        return Absent;
    }
    let file = if matches!(mode, File | Auto) {
        match std::fs::read(dir.join("auth.json")) {
            Ok(bytes) => parse_codex_auth_json(&bytes),
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Unknown,
            _ => None,
        }
    } else {
        None
    };
    if file.as_ref().is_some_and(CodexOAuthToken::is_live) {
        return Present;
    }
    #[cfg(target_os = "macos")]
    if mode != File
        && codex_home.is_none()
        && std::env::var_os("CODEX_HOME").is_none_or(|home| home.is_empty())
        && is_os_default_home()
    {
        return cached_keychain_presence(file);
    }
    Absent
}

#[cfg(target_os = "macos")]
struct CachedPresence {
    expires: std::time::Instant,
    account: Option<String>,
    status: CodexOAuthPresence,
}
#[cfg(target_os = "macos")]
static CACHE: std::sync::Mutex<(u64, Option<CachedPresence>)> = std::sync::Mutex::new((0, None));

#[cfg(target_os = "macos")]
pub(super) fn invalidate() {
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    *cache = (cache.0.wrapping_add(1), None);
}

#[cfg(target_os = "macos")]
fn cached_keychain_presence(file: Option<CodexOAuthToken>) -> CodexOAuthPresence {
    use std::time::{Duration, Instant};
    let account = file.as_ref().and_then(|token| token.account_id.clone());
    let started = Instant::now();
    let generation = {
        let cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = &cache.1
            && started < entry.expires
            && entry.account == account
        {
            return entry.status;
        }
        cache.0
    };
    let keychain = match query_macos_keychain_generic_password("Codex Auth", true) {
        MacosKeychainQuery::Present(bytes) => parse_codex_auth_json(bytes.trim_ascii()),
        MacosKeychainQuery::Absent => None,
        MacosKeychainQuery::Unknown => return CodexOAuthPresence::Unknown,
    };
    let mut ttl = Duration::from_secs(60);
    let status = if let Some(token) =
        select_auto_store_token(file, keychain).filter(CodexOAuthToken::is_live)
    {
        if !token.has_refresh_token
            && let Some(exp) = token.expires_at_unix
        {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            ttl = ttl.min(Duration::from_secs(exp.max(0) as u64).saturating_sub(now));
        }
        CodexOAuthPresence::Present
    } else {
        CodexOAuthPresence::Absent
    };
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if cache.0 == generation {
        *cache = (
            generation.wrapping_add(1),
            Some(CachedPresence {
                expires: started + ttl,
                account,
                status,
            }),
        );
    }
    status
}
