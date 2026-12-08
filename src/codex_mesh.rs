//! Mesh Codex subscription peer ranking, signed raw-SSE relay, and owning-peer forwarding.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{Stream, StreamExt};
use reqwest::Client;
use reqwest::header::{HeaderName, HeaderValue};
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

use crate::identity::DeviceIdentity;
use crate::net::gate::sign_device_request;
use crate::roster::{CODEX_SUBSCRIPTION_FEATURE, CandidatePeer, decode_sec1};
use sha2::{Digest, Sha256};

pub const DEFAULT_CHATGPT_CODEX_RESPONSES_URL: &str =
    "https://chatgpt.com/backend-api/codex/responses";
pub const DEFAULT_PEER_COOLDOWN: Duration = Duration::from_secs(60);
const TOKEN_REFRESH_SKEW_SECS: i64 = 60;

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
        let stream = response
            .bytes_stream()
            .map(|item| item.map(|b| b.to_vec()).map_err(|e| e.to_string()));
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
    let mut ranked: Vec<(u8, u8, String, RankedCodexPeer)> = Vec::new();
    for candidate in candidates {
        if candidate.is_self || !candidate.account_authenticated {
            continue;
        }
        if !candidate
            .features
            .iter()
            .any(|feature| feature == CODEX_SUBSCRIPTION_FEATURE)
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
        let tier = if always_on_ready {
            0
        } else if candidate.always_on == Some(true) {
            1
        } else {
            2
        };
        let seen_key = candidate.last_seen_at.clone().unwrap_or_default();
        ranked.push((
            tier,
            u8::from(candidate.last_seen_at.is_none()),
            seen_key,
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
    matches!(status, 401 | 403 | 500 | 502 | 503 | 504)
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
        .filter(|value| !value.is_empty())
    {
        req = req.header("authorization", format!("Bearer {bearer}"));
    }
    req = apply_codex_headers(req, inbound_headers);
    let resp =
        req.body(raw_body.to_vec()).send().await.map_err(|error| {
            format!("mesh codex relay to {}: {error}", target.target_registry_id)
        })?;
    Ok(CodexRawStream::from_reqwest(resp))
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
    if let Ok(dir) = std::env::var("CODEX_HOME") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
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
        .and_then(|bytes| parse_codex_auth_json(&bytes))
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
    if !output.status.success() {
        return None;
    }
    parse_codex_auth_json(output.stdout.trim_ascii())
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
        let _guard = self.lock.lock().await;
        if let Some(current) = read_local_codex_oauth_token(codex_home) {
            let rotated = failed_access_token
                .is_some_and(|failed| !failed.is_empty() && current.access_token != failed);
            if rotated && !current.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS) {
                return Ok(current);
            }
            if failed_access_token.is_none()
                && !current.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS)
            {
                return Ok(current);
            }
        }
        refresh_fn().await?;
        read_local_codex_oauth_token(codex_home)
            .ok_or_else(|| "Codex OAuth credentials unavailable after refresh".to_string())
    }
}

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
    let mut token = read_local_codex_oauth_token(codex_home)
        .ok_or_else(|| "No local Codex OAuth login available on this device".to_string())?;
    if token.is_expired_with_skew(TOKEN_REFRESH_SKEW_SECS) {
        token = coordinator
            .refresh_once(codex_home, Some(token.access_token.as_str()), &refresh_fn)
            .await?;
    }

    let first = send_upstream_once(upstream_url, &token, inbound_headers, raw_body).await?;
    if first.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(CodexRawStream::from_reqwest(first));
    }

    let refreshed = coordinator
        .refresh_once(codex_home, Some(token.access_token.as_str()), || {
            refresh_fn()
        })
        .await?;
    let second = send_upstream_once(upstream_url, &refreshed, inbound_headers, raw_body).await?;
    Ok(CodexRawStream::from_reqwest(second))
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
    req.body(raw_body.to_vec())
        .send()
        .await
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
