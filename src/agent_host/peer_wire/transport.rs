use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{DeviceBook, DeviceId, DeviceIdentity, OpId, SignedOp};
use axum::http::header;

use super::{
    MAX_RESPONSE_BYTES, PROTOCOL_VERSION, PeerCommand, PeerError, RECONCILE_ATTEMPT_TIMEOUT,
    RECONCILE_BASE_DELAY, RECONCILE_MAX_DELAY, RECONCILE_WINDOW, REPLY_STORE, REQUEST_STORE,
    REQUEST_TIMEOUT, ROUTE_PATH, ReplyPayload, RequestPayload, decode_frame, frame_envelope,
    now_ms, seal_payload, verified_device_key, verify_envelope,
};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Recorded state of one admitted request id.
pub enum ReplayState {
    Pending,
    Completed(Vec<u8>),
}

impl ReplayState {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Pending => vec![0],
            Self::Completed(bytes) => {
                let mut out = Vec::with_capacity(1 + bytes.len());
                out.push(1);
                out.extend_from_slice(bytes);
                out
            }
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, PeerError> {
        match bytes.split_first() {
            Some((&0, &[])) => Ok(Self::Pending),
            Some((&1, reply)) => Ok(Self::Completed(reply.to_vec())),
            _ => Err(PeerError::Invalid("corrupt replay record".into())),
        }
    }
}

/// In-process claim on one request id, held while admitting or handling it.
/// Owns its share of the in-flight set so the handler can run in its own task.
#[derive(Debug)]
pub struct ReplayClaim {
    in_flight: Arc<Mutex<HashSet<OpId>>>,
    id: OpId,
}

impl Drop for ReplayClaim {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

/// Outcome of looking up one request id in the durable replay store.
pub enum ReplayResolution {
    /// The handler already finished; serve this stored reply verbatim.
    Completed(Vec<u8>),
    /// This request holds the claim and must run the handler. Covers both a
    /// fresh id and a durable `Pending` record whose earlier handler is gone
    /// (crash or a restart); handlers are idempotent on their command, so
    /// re-running reconciles the request instead of failing it.
    Claimed(ReplayClaim),
    /// Another request is still running the handler and did not finish within
    /// the wait budget. The client should retry the same request.
    StillPending,
}

/// Durable replay state: one file per request id under a private, fsynced directory.
#[derive(Debug)]
pub struct ReplayStore {
    dir: PathBuf,
    _lease: std::fs::File,
    in_flight: Arc<Mutex<HashSet<OpId>>>,
}

impl ReplayStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, PeerError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lease = options.open(dir.join("replay.lock"))?;
        lease
            .try_lock()
            .map_err(|_| PeerError::Invalid("replay store is held by another server".into()))?;
        Ok(Self {
            dir,
            _lease: lease,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    fn path(&self, id: &OpId) -> PathBuf {
        self.dir.join(format!("{}.replay", id.to_hex()))
    }

    pub fn get(&self, id: &OpId) -> Result<Option<ReplayState>, PeerError> {
        match std::fs::read(self.path(id)) {
            Ok(bytes) => Ok(Some(ReplayState::decode(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn claim(&self, id: &OpId) -> Result<Option<ReplayClaim>, PeerError> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if in_flight.insert(*id) {
            Ok(Some(ReplayClaim {
                in_flight: Arc::clone(&self.in_flight),
                id: *id,
            }))
        } else {
            Ok(None)
        }
    }

    /// Resolve a non-read-only request id for execution. Completed replies are
    /// returned as-is; an in-flight duplicate waits up to `wait` for the
    /// original handler to finish; a stale `Pending` record is claimed so the
    /// handler runs again and the reply is durably recorded.
    pub async fn resolve(&self, id: &OpId, wait: Duration) -> Result<ReplayResolution, PeerError> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(ReplayState::Completed(reply)) = self.get(id)? {
                return Ok(ReplayResolution::Completed(reply));
            }
            if let Some(claim) = self.claim(id)? {
                return Ok(ReplayResolution::Claimed(claim));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(ReplayResolution::StillPending);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn admit(&self, id: &OpId) -> Result<(), PeerError> {
        self.write_state(id, &ReplayState::Pending)
    }

    pub fn complete(&self, id: &OpId, reply: Vec<u8>) -> Result<(), PeerError> {
        self.write_state(id, &ReplayState::Completed(reply))
    }

    fn write_state(&self, id: &OpId, state: &ReplayState) -> Result<(), PeerError> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(self.path(id))?;
        file.write_all(&state.encode())?;
        file.sync_all()?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

/// Verified mesh endpoint (HTTPS, loopback HTTP, or encrypted Tailscale CGNAT/ULA).
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub(super) url: reqwest::Url,
}

impl PeerEndpoint {
    pub fn new(url: &str) -> Result<Self, PeerError> {
        let url = reqwest::Url::parse(url)
            .map_err(|_| PeerError::Invalid("invalid endpoint URL".into()))?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(PeerError::Invalid(
                "endpoint URL must not carry credentials or a fragment".into(),
            ));
        }
        let host = url.host_str().unwrap_or("");
        let protected_http = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| match ip {
                    std::net::IpAddr::V4(ip) => {
                        ip.is_loopback()
                            || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
                    }
                    std::net::IpAddr::V6(ip) => {
                        ip.is_loopback() || {
                            let segments = ip.segments();
                            segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
                        }
                    }
                });
        match url.scheme() {
            "https" => {}
            "http" if protected_http => {}
            _ => {
                return Err(PeerError::Invalid(
                    "endpoint must use HTTPS, loopback, or the encrypted Tailscale address range"
                        .into(),
                ));
            }
        }
        let url = url
            .join(ROUTE_PATH)
            .map_err(|_| PeerError::Invalid("endpoint URL cannot host the route".into()))?;
        Ok(Self { url })
    }
}

/// Authenticated peer client.
pub struct PeerClient<D: DeviceBook> {
    identity: Arc<DeviceIdentity>,
    devices: D,
    target: DeviceId,
    endpoint: PeerEndpoint,
    http: reqwest::Client,
    request_timeout: Duration,
    reconcile_window: Duration,
    reconcile_attempt_timeout: Duration,
}

impl<D: DeviceBook> PeerClient<D> {
    pub fn new(
        identity: Arc<DeviceIdentity>,
        devices: D,
        target: DeviceId,
        endpoint: PeerEndpoint,
    ) -> Result<Self, PeerError> {
        let _ = verified_device_key(
            &devices,
            &target,
            || PeerError::Invalid("target device is not trusted".into()),
            || PeerError::Invalid("target device key mismatch".into()),
        )?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| PeerError::Transport(e.to_string()))?;
        Ok(Self {
            identity,
            devices,
            target,
            endpoint,
            http,
            request_timeout: REQUEST_TIMEOUT,
            reconcile_window: RECONCILE_WINDOW,
            reconcile_attempt_timeout: RECONCILE_ATTEMPT_TIMEOUT,
        })
    }

    /// Override the per-attempt request deadline (tests and channel tuning).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override how long an uncertain outcome is reconciled before giving up.
    pub fn with_reconcile_window(mut self, window: Duration) -> Self {
        self.reconcile_window = window;
        self
    }

    /// Override the cap on a single reconciliation attempt.
    pub fn with_reconcile_attempt_timeout(mut self, timeout: Duration) -> Self {
        self.reconcile_attempt_timeout = timeout;
        self
    }

    pub async fn command(&self, command: PeerCommand) -> Result<serde_json::Value, PeerError> {
        command.validate()?;
        let read_only = command.is_read_only();
        let request = RequestPayload {
            v: PROTOCOL_VERSION,
            target: self.target,
            timestamp_ms: now_ms(),
            command,
        };
        let envelope = seal_payload(REQUEST_STORE, &request, &self.identity)?;
        let body = frame_envelope(&envelope, &request)?;
        match self.send_once(&body, &envelope, self.request_timeout).await {
            Ok(reply) => Ok(reply),
            Err(error) if !read_only && error.is_uncertain() => {
                self.reconcile(&body, &envelope, error).await
            }
            Err(error) => Err(error),
        }
    }

    /// Reconcile a non-read-only request whose outcome is unknown: a timeout,
    /// a dropped connection, a gateway 5xx, or a peer that is still working.
    /// The exact same signed frame is resent (same request id), so the peer
    /// replays a finished reply, waits for an in-flight handler, or re-runs an
    /// idempotent handler whose earlier attempt died. Only when the whole
    /// window is exhausted does the caller get a plain unreachable error that
    /// names the peer.
    async fn reconcile(
        &self,
        body: &[u8],
        envelope: &SignedOp,
        first_failure: PeerError,
    ) -> Result<serde_json::Value, PeerError> {
        let deadline = tokio::time::Instant::now() + self.reconcile_window;
        let mut last = first_failure;
        let mut attempt = 0u32;
        loop {
            let delay = reconcile_delay(attempt);
            let now = tokio::time::Instant::now();
            if now + delay >= deadline {
                break;
            }
            tokio::time::sleep(delay).await;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let timeout = remaining.min(self.reconcile_attempt_timeout);
            match self.send_once(body, envelope, timeout).await {
                Ok(reply) => return Ok(reply),
                Err(error) if error.is_uncertain() => {
                    last = error;
                    attempt = attempt.saturating_add(1);
                }
                Err(error) => return Err(error),
            }
        }
        Err(self.unavailable(reconcile_reason(&last, self.reconcile_window)))
    }

    async fn send_once(
        &self,
        body: &[u8],
        request_envelope: &SignedOp,
        timeout: Duration,
    ) -> Result<serde_json::Value, PeerError> {
        let mut response = self
            .http
            .post(self.endpoint.url.clone())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .timeout(timeout)
            .body(body.to_vec())
            .send()
            .await
            .map_err(PeerError::Connection)?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(self.status_error(status, &text));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES)
        {
            return Err(PeerError::Invalid("response body too large".into()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(PeerError::Connection)? {
            if bytes.len() as u64 + chunk.len() as u64 > MAX_RESPONSE_BYTES {
                return Err(PeerError::Invalid("response body too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        self.verify_reply(&bytes, request_envelope).await
    }

    fn status_error(&self, status: reqwest::StatusCode, body: &str) -> PeerError {
        let message = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .filter(|message| !message.is_empty());
        let detail = message
            .clone()
            .unwrap_or_else(|| format!("http status {status}"));
        match status.as_u16() {
            400 => PeerError::Invalid(detail),
            401 => PeerError::Unauthenticated,
            409 => match detail.as_str() {
                "definition bundle digest does not match its contents" => PeerError::DigestMismatch,
                "definition bundle conflicts with divergent receiver state" => PeerError::Divergent,
                // Peers still on the previous protocol answer a Pending replay
                // with 409 and this sentence; treat it as "still working" so
                // reconciliation keeps retrying instead of aborting the chat.
                "request is a replay whose outcome is unknown; not retried" => {
                    PeerError::InProgress
                }
                _ => PeerError::Transport(format!("http status {status}")),
            },
            422 => PeerError::Handler(detail),
            501 => PeerError::Unsupported,
            503 if message.as_deref()
                == Some("the peer is still working on the request; retry the same request") =>
            {
                PeerError::InProgress
            }
            code if (500..600).contains(&code) => self.unavailable(format!("http status {status}")),
            _ => PeerError::Transport(format!("http status {status}")),
        }
    }

    fn peer_label(&self) -> String {
        let url = &self.endpoint.url;
        let host = match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            _ => "unknown host".into(),
        };
        let device = self.target.to_hex();
        let short = &device[..device.len().min(8)];
        format!("{host} (device {short})")
    }

    fn unavailable(&self, reason: impl Into<String>) -> PeerError {
        PeerError::Unavailable {
            peer: self.peer_label(),
            reason: reason.into(),
        }
    }

    async fn verify_reply(
        &self,
        bytes: &[u8],
        request_envelope: &SignedOp,
    ) -> Result<serde_json::Value, PeerError> {
        let (reply_envelope, payload): (SignedOp, ReplyPayload) =
            decode_frame(bytes, None, |msg| PeerError::Transport(msg.into()))?;
        if payload.v != PROTOCOL_VERSION {
            return Err(PeerError::Transport("unsupported reply version".into()));
        }
        if reply_envelope.body.device != self.target
            || payload.request_id != request_envelope.id
            || payload.requester != self.identity.device_id()
        {
            return Err(PeerError::Unauthenticated);
        }
        let key = verified_device_key(
            &self.devices,
            &self.target,
            || PeerError::Unauthenticated,
            || PeerError::Unauthenticated,
        )?;
        verify_envelope(&reply_envelope, REPLY_STORE, &payload, &key)?;
        if let Some(error) = payload.error {
            return Err(match error.as_str() {
                "the requested operation is not supported by this handler" => {
                    PeerError::Unsupported
                }
                // Older peers stored this sentence as a handler error on a
                // Pending replay; keep reconciling instead of aborting.
                "request is a replay whose outcome is unknown; not retried" => {
                    PeerError::InProgress
                }
                _ => PeerError::Handler(error),
            });
        }
        payload
            .payload
            .ok_or_else(|| PeerError::Transport("reply carried no payload".into()))
    }
}

impl PeerError {
    /// True when the request may have reached the peer and its outcome is not
    /// yet known, so resending the same signed frame is safe and useful.
    fn is_uncertain(&self) -> bool {
        match self {
            Self::Connection(_) | Self::InProgress | Self::Unavailable { .. } => true,
            Self::Transport(message) => {
                message.starts_with("http status 5") || message.starts_with("http status 429")
            }
            _ => false,
        }
    }
}

/// Bounded exponential backoff with +/-25% jitter derived from the wall clock,
/// so concurrent clients do not retry in lockstep.
fn reconcile_delay(attempt: u32) -> Duration {
    let exp = RECONCILE_BASE_DELAY
        .saturating_mul(1u32 << attempt.min(5))
        .min(RECONCILE_MAX_DELAY);
    let millis = exp.as_millis() as u64;
    let spread = (millis / 4).max(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    let offset = nanos.wrapping_mul(2_654_435_761) % (spread * 2 + 1);
    Duration::from_millis(millis.saturating_sub(spread) + offset)
}

fn reconcile_reason(last: &PeerError, window: Duration) -> String {
    let secs = window.as_secs().max(1);
    match last {
        PeerError::Connection(cause) if cause.is_timeout() => {
            format!("requests timed out and the peer did not answer within {secs}s of retries")
        }
        PeerError::Connection(cause) => {
            format!("connection failed while reconciling for {secs}s: {cause}")
        }
        PeerError::InProgress => format!("the request did not finish within {secs}s of retries"),
        other => other.to_string(),
    }
}
