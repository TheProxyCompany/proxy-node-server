//! Mesh Codex subscription peer ranking, signed raw-SSE relay, and owning-peer forwarding.
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{Stream, StreamExt};
use reqwest::Client;
use reqwest::header::{HeaderName, HeaderValue};

use crate::identity::DeviceIdentity;
use crate::net::gate::sign_device_request;
use crate::roster::{CODEX_SUBSCRIPTION_FEATURE, CandidatePeer, RECENT_PULL_GRACE, decode_sec1};
use sha2::{Digest, Sha256};

pub const DEFAULT_CHATGPT_CODEX_RESPONSES_URL: &str =
    "https://chatgpt.com/backend-api/codex/responses";
pub const DEFAULT_PEER_COOLDOWN: Duration = Duration::from_secs(60);
pub const CODEX_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
pub const CODEX_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

fn is_forwarded_codex_header(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "content-type"
            | "originator"
            | "user-agent"
            | "openai-beta"
            | "session-id"
            | "session_id"
            | "conversation-id"
            | "conversation_id"
            | "thread-id"
            | "x-client-request-id"
            | "x-codex-beta-features"
            | "x-codex-window-id"
            | "x-codex-turn-metadata"
    )
}

fn shared_http_client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("build codex mesh http client")
    })
}

pub struct CodexRawStream {
    pub status: u16,
    pub content_type: String,
    pub stream: Pin<Box<dyn Stream<Item = Result<Vec<u8>, String>> + Send>>,
}

impl CodexRawStream {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn from_reqwest(response: reqwest::Response) -> Self {
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| "text/event-stream".to_string());
        let stream = futures_util::stream::unfold(response.bytes_stream(), |mut st| async move {
            match tokio::time::timeout(CODEX_STREAM_IDLE_TIMEOUT, st.next()).await {
                Ok(Some(Ok(b))) => Some((Ok(b.to_vec()), st)),
                Ok(Some(Err(e))) => Some((Err(e.to_string()), st)),
                Ok(None) => None,
                Err(_) => Some((Err("codex upstream stream idle timeout".to_string()), st)),
            }
        });
        Self {
            status,
            content_type,
            stream: Box::pin(stream),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedCodexPeer {
    pub registry_device_id: String,
    pub mesh_device_id: String,
    pub label: Option<String>,
    pub always_on_ready: bool,
}

#[derive(Clone, Debug)]
pub struct CodexPeerHealth {
    cooldown: Duration,
    unhealthy_until: Arc<StdMutex<HashMap<String, Instant>>>,
}

impl Default for CodexPeerHealth {
    fn default() -> Self {
        Self::new(DEFAULT_PEER_COOLDOWN)
    }
}

impl CodexPeerHealth {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            unhealthy_until: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub fn mark_unhealthy(&self, registry_device_id: &str) {
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            let now = Instant::now();
            guard.retain(|_, expiry| *expiry > now);
            guard.insert(registry_device_id.to_string(), now + self.cooldown);
        }
    }

    pub fn mark_healthy(&self, id: &str) {
        if let Ok(mut g) = self.unhealthy_until.lock() {
            g.remove(id);
        }
    }

    pub fn is_unhealthy(&self, id: &str) -> bool {
        self.unhealthy_until
            .lock()
            .ok()
            .and_then(|g| g.get(id).copied())
            .is_some_and(|e| e > Instant::now())
    }
}

pub fn rank_codex_peers(
    candidates: &[CandidatePeer],
    local_public_key_hex: &str,
    trusted_mesh_ids: &HashSet<String>,
    health: Option<&CodexPeerHealth>,
) -> Vec<RankedCodexPeer> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut ranked: Vec<(u8, u8, String, RankedCodexPeer)> = Vec::new();
    for candidate in candidates {
        if candidate.is_self
            || !candidate.account_authenticated
            || !candidate
                .features
                .iter()
                .any(|f| f == CODEX_SUBSCRIPTION_FEATURE)
        {
            continue;
        }
        let Some(sec1) = candidate
            .mesh_public_key_hex
            .as_deref()
            .filter(|k| !k.eq_ignore_ascii_case(local_public_key_hex))
            .and_then(decode_sec1)
        else {
            continue;
        };
        let mesh_id = hex::encode(Sha256::digest(sec1));
        if !trusted_mesh_ids.contains(&mesh_id)
            || health.is_some_and(|h| h.is_unhealthy(&candidate.device_id))
        {
            continue;
        }
        let always_on_ready = candidate.always_on == Some(true) && candidate.always_on_ready;
        if !always_on_ready && !seen_within_grace(candidate.last_seen_at.as_deref(), now_unix) {
            continue;
        }
        let tier = if always_on_ready {
            0
        } else if candidate.always_on == Some(true) {
            1
        } else {
            2
        };
        ranked.push((
            tier,
            u8::from(candidate.last_seen_at.is_none()),
            candidate.last_seen_at.clone().unwrap_or_default(),
            RankedCodexPeer {
                registry_device_id: candidate.device_id.clone(),
                mesh_device_id: mesh_id,
                label: candidate.label.clone(),
                always_on_ready,
            },
        ));
    }
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.registry_device_id.cmp(&b.3.registry_device_id))
    });
    ranked.into_iter().map(|(_, _, _, peer)| peer).collect()
}

pub fn should_failover_peer_status(status: u16) -> bool {
    matches!(status, 401 | 403 | 429 | 500 | 502 | 503 | 504)
}

#[derive(Debug, Clone)]
pub struct CodexRelayTarget<'a> {
    pub origin: &'a str,
    pub username: &'a str,
    pub local_registry_id: &'a str,
    pub target_registry_id: &'a str,
    pub tunnel_bearer_token: Option<&'a str>,
}

pub async fn relay_codex_responses(
    identity: &DeviceIdentity,
    target: &CodexRelayTarget<'_>,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<CodexRawStream, String> {
    let canonical = format!(
        "https://{}.proxy.ing",
        target.username.trim().to_ascii_lowercase()
    );
    if target.origin.trim_end_matches('/') != canonical {
        return Err("Unapproved mesh relay origin".into());
    }
    relay_codex_responses_inner(identity, target, inbound_headers, raw_body).await
}

/// Loopback-only relay entry point for in-process E2E harnesses. Compiled only
/// under `#[cfg(test)]` or the `test-support` feature.
#[cfg(any(test, feature = "test-support"))]
pub async fn relay_codex_responses_loopback_test(
    identity: &DeviceIdentity,
    target: &CodexRelayTarget<'_>,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<CodexRawStream, String> {
    if !target.origin.starts_with("http://127.0.0.1:") {
        return Err("Loopback test relay requires http://127.0.0.1:<port>".into());
    }
    let sanitized = CodexRelayTarget {
        tunnel_bearer_token: None,
        ..target.clone()
    };
    relay_codex_responses_inner(identity, &sanitized, inbound_headers, raw_body).await
}

async fn relay_codex_responses_inner(
    identity: &DeviceIdentity,
    target: &CodexRelayTarget<'_>,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<CodexRawStream, String> {
    let path = format!(
        "/devices/{}/inference/codex/responses",
        target.target_registry_id
    );
    let url = format!("{}{path}", target.origin.trim_end_matches('/'));
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock before UNIX_EPOCH: {error}"))?
        .as_secs()
        .to_string();
    let (body_sha256, signature) = sign_device_request(
        identity,
        target.username,
        "POST",
        &path,
        &timestamp,
        raw_body,
    );
    let mut req = shared_http_client()
        .post(&url)
        .header("x-proxy-device-id", target.local_registry_id)
        .header("x-proxy-device-timestamp", &timestamp)
        .header("x-proxy-device-auth-version", "2")
        .header("x-proxy-device-body-sha256", &body_sha256)
        .header("x-proxy-device-signature", &signature);
    if let Some(bearer) = target
        .tunnel_bearer_token
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        req = req.header("authorization", format!("Bearer {bearer}"));
    }
    req = apply_codex_headers(req, inbound_headers);
    let resp = tokio::time::timeout(CODEX_HEADER_TIMEOUT, req.body(raw_body.to_vec()).send())
        .await
        .map_err(|_| {
            format!(
                "mesh codex relay to {}: header timeout",
                target.target_registry_id
            )
        })?
        .map_err(|e| format!("mesh codex relay to {}: {e}", target.target_registry_id))?;
    Ok(CodexRawStream::from_reqwest(resp))
}

#[path = "codex_mesh_auth.rs"]
mod auth;
use auth::TOKEN_REFRESH_SKEW_SECS;
#[cfg(target_os = "macos")]
pub use auth::macos_keychain_service_presence;
pub use auth::{
    CodexCredentialsStoreMode, CodexOAuthPresence, CodexOAuthToken, CodexRefreshCoordinator,
    check_live_codex_oauth, has_live_codex_oauth, parse_codex_auth_json,
    read_codex_credentials_store_mode, read_codex_oauth_token_with_keychain_reader,
    read_local_codex_oauth_token, resolve_codex_home,
};

pub async fn forward_codex_responses_upstream<F>(
    upstream_url: &str,
    codex_home: Option<&Path>,
    coordinator: &CodexRefreshCoordinator,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
    refresh_fn: F,
) -> Result<CodexRawStream, String>
where
    F: Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
{
    if upstream_url != DEFAULT_CHATGPT_CODEX_RESPONSES_URL {
        return Err("Unapproved Codex endpoint".into());
    }
    forward_codex_responses_with_reader(
        upstream_url,
        || auth::read_owned_token(codex_home),
        coordinator,
        inbound_headers,
        raw_body,
        refresh_fn,
    )
    .await
}

/// Loopback-only owning-peer forwarder for in-memory synthetic E2E harnesses.
/// Compiled only under `#[cfg(test)]` or `feature = "test-support"`, and reads
/// tokens exclusively from the supplied in-memory closure (never from disk or
/// Keychain).
#[cfg(any(test, feature = "test-support"))]
pub async fn forward_codex_responses_loopback_test<R, F>(
    upstream_url: &str,
    read_synthetic_token: R,
    coordinator: &CodexRefreshCoordinator,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
    refresh_fn: F,
) -> Result<CodexRawStream, String>
where
    R: Fn() -> Option<CodexOAuthToken>,
    F: Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
{
    if !upstream_url.starts_with("http://127.0.0.1:") {
        return Err("Loopback test forwarder requires http://127.0.0.1:<port>".into());
    }
    forward_codex_responses_with_reader(
        upstream_url,
        || std::future::ready(Ok(read_synthetic_token())),
        coordinator,
        inbound_headers,
        raw_body,
        refresh_fn,
    )
    .await
}

async fn forward_codex_responses_with_reader<R, T, F>(
    upstream_url: &str,
    read_token: R,
    coordinator: &CodexRefreshCoordinator,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
    refresh_fn: F,
) -> Result<CodexRawStream, String>
where
    R: Fn() -> T,
    T: Future<Output = Result<Option<CodexOAuthToken>, String>>,
    F: Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>,
{
    let mut token = read_token()
        .await?
        .ok_or_else(|| "No local Codex OAuth login available on this device".to_string())?;
    if token.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS) {
        token = coordinator
            .refresh_once_with_reader(&read_token, Some(token.access_token.as_str()), &refresh_fn)
            .await?;
    }
    let first = send_upstream_once(upstream_url, &token, inbound_headers, raw_body).await?;
    if first.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(CodexRawStream::from_reqwest(first));
    }
    let refreshed = coordinator
        .refresh_once_with_reader(&read_token, Some(token.access_token.as_str()), &refresh_fn)
        .await?;
    Ok(CodexRawStream::from_reqwest(
        send_upstream_once(upstream_url, &refreshed, inbound_headers, raw_body).await?,
    ))
}

async fn send_upstream_once(
    upstream_url: &str,
    token: &CodexOAuthToken,
    inbound_headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<reqwest::Response, String> {
    let mut req = shared_http_client()
        .post(upstream_url)
        .header("authorization", format!("Bearer {}", token.access_token));
    if let Some(account_id) = token.account_id.as_deref() {
        req = req.header("chatgpt-account-id", account_id);
    }
    req = apply_codex_headers(req, inbound_headers);
    tokio::time::timeout(CODEX_HEADER_TIMEOUT, req.body(raw_body.to_vec()).send())
        .await
        .map_err(|_| "upstream codex responses request header timeout".to_string())?
        .map_err(|error| format!("upstream codex responses request failed: {error}"))
}

fn apply_codex_headers(
    mut req: reqwest::RequestBuilder,
    inbound: &[(String, String)],
) -> reqwest::RequestBuilder {
    let (mut has_ct, mut has_accept) = (false, false);
    for (name, val) in inbound {
        let lower = name.to_ascii_lowercase();
        if !is_forwarded_codex_header(&lower) {
            continue;
        }
        has_ct |= lower == "content-type";
        has_accept |= lower == "accept";
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(val),
        ) {
            req = req.header(hn, hv);
        }
    }
    if !has_ct {
        req = req.header("content-type", "application/json");
    }
    if !has_accept {
        req = req.header("accept", "text/event-stream");
    }
    req
}

fn seen_within_grace(last_seen_at: Option<&str>, now_unix: i64) -> bool {
    last_seen_at
        .and_then(parse_rfc3339_utc_secs)
        .is_some_and(|seen| now_unix - seen <= RECENT_PULL_GRACE.as_secs() as i64)
}

fn parse_rfc3339_utc_secs(raw: &str) -> Option<i64> {
    let b = raw.trim().as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let d2 = |i: usize| std::str::from_utf8(&b[i..i + 2]).ok()?.parse::<i64>().ok();
    let y: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let (mo, da, h, mi, se) = (d2(5)?, d2(8)?, d2(11)?, d2(14)?, d2(17)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let y_adj = y - i64::from(mo <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + da - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + h * 3_600 + mi * 60 + se)
}
