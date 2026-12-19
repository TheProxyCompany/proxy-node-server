//! Replay guard persistence, Axum `/party-start` handler, and outbound HTTP client.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;

use super::{
    FIRE_MAX_SKEW, FireDispatch, FireReject, FireRequest, FireStage, PartyFireDbHost, START_ROUTE,
    seal_fire_request, unix_ms, verify_fire_request,
};
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::mesh_sync::party_files;
use crate::sqlite::SqliteError;
use crate::{DeviceId, DeviceIdentity, NodeClock, OpId};

/// How long a seen envelope id is retained, from receipt. Twice the skew: a
/// sender clock up to `FIRE_MAX_SKEW` ahead keeps its bytes fresh until
/// `issued_at + FIRE_MAX_SKEW`, which is at most `receipt + 2 * FIRE_MAX_SKEW`
/// so an entry always outlives the window in which its bytes could still
/// pass the freshness check.
const SEEN_RETENTION_MS: u64 = 2 * FIRE_MAX_SKEW.as_millis() as u64;

/// Durable sidecar replay guard shared by signed peer RPC endpoints.
pub struct ReplayGuard {
    label: &'static str,
    seen: Mutex<HashMap<OpId, u64>>,
    seen_path: Option<PathBuf>,
    seen_version: AtomicU64,
    seen_written: AtomicU64,
    seen_persist: Mutex<()>,
}

impl ReplayGuard {
    pub fn new<P: MeshPoolHost>(pool: &P, filename: &str, label: &'static str) -> Self {
        let seen_path = pool.get().ok().map(|db| db.data_dir().join(filename));
        let seen = seen_path
            .as_deref()
            .map(|path| load_seen(path, label))
            .unwrap_or_default();
        Self {
            label,
            seen: Mutex::new(seen),
            seen_path,
            seen_version: AtomicU64::new(0),
            seen_written: AtomicU64::new(0),
            seen_persist: Mutex::new(()),
        }
    }

    pub fn is_seen(&self, id: &OpId) -> bool {
        let Ok(seen) = self.seen.lock() else {
            return false;
        };
        let now = unix_ms();
        seen.get(id).is_some_and(|expires| *expires > now)
    }

    pub fn record_first_sighting(&self, id: OpId) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        let now = unix_ms();
        seen.retain(|_, expires| *expires > now);
        let first = seen.insert(id, now + SEEN_RETENTION_MS).is_none();
        let snapshot = first.then(|| {
            (
                self.seen_version.fetch_add(1, Ordering::Relaxed) + 1,
                seen.clone(),
            )
        });
        drop(seen);
        if let (Some((version, snapshot)), Some(path)) = (snapshot, &self.seen_path) {
            let Ok(_persist) = self.seen_persist.lock() else {
                return first;
            };
            if self.seen_written.load(Ordering::Relaxed) < version {
                persist_seen(path, &snapshot, self.label);
                self.seen_written.store(version, Ordering::Relaxed);
            }
        }
        first
    }
}

fn load_seen(path: &Path, label: &str) -> HashMap<OpId, u64> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HashMap::new(),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "{label}: replay guard read failed");
            return HashMap::new();
        }
    };
    let entries = match serde_json::from_str::<HashMap<String, u64>>(&raw) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "{label}: replay guard parse failed");
            return HashMap::new();
        }
    };
    let now = unix_ms();
    entries
        .into_iter()
        .filter(|(_, expires)| *expires > now)
        .filter_map(|(id, expires)| {
            let bytes = hex::decode(&id).ok()?;
            let arr = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
            Some((OpId::from_bytes(arr), expires))
        })
        .collect()
}

fn persist_seen(path: &Path, seen: &HashMap<OpId, u64>, label: &str) {
    let entries: HashMap<String, u64> = seen
        .iter()
        .map(|(id, expires)| (hex::encode(id.as_bytes()), *expires))
        .collect();
    match serde_json::to_string(&entries) {
        Ok(raw) => {
            if let Err(error) = std::fs::write(path, raw) {
                tracing::warn!(%error, path = %path.display(), "{label}: replay guard persist failed");
            }
        }
        Err(error) => {
            tracing::warn!(%error, "{label}: replay guard encode failed");
        }
    }
}

/// State behind `POST /party-start`.
pub struct PartyFireState<P: MeshPoolHost>
where
    P::Db: PartyFireDbHost,
{
    pool: P,
    local: DeviceId,
    dispatch: Arc<FireDispatch<P::Db>>,
    replay: ReplayGuard,
}

impl<P: MeshPoolHost> PartyFireState<P>
where
    P::Db: PartyFireDbHost,
{
    pub fn new(pool: P, local: DeviceId, dispatch: Arc<FireDispatch<P::Db>>) -> Self {
        let replay = ReplayGuard::new(&pool, "party-fire-seen.json", "party fire");
        Self {
            pool,
            local,
            dispatch,
            replay,
        }
    }

    fn record_first_sighting(&self, id: OpId) -> bool {
        self.replay.record_first_sighting(id)
    }

    /// Verify and execute one fire request; the whole receiving-side path
    /// minus HTTP framing, so tests drive it directly.
    pub fn execute(&self, bytes: &[u8]) -> Result<serde_json::Value, FireReject> {
        let now_ms = unix_ms();
        let verified = verify_fire_request(&self.pool, &self.local, bytes, now_ms)?;
        let first_sighting = self.record_first_sighting(verified.envelope_id);
        let db = self.pool.get().map_err(FireStage::Pool.reject())?;
        let operation = verified.request.operation_id.as_deref().map(|id| {
            super::completed::CompletedOperations::new(db.data_dir(), &verified.sender.to_hex(), id)
        });
        let ledger_error = |err: std::io::Error| {
            FireStage::RecordFired.reject()(SqliteError::Other(format!("operation ledger: {err}")))
        };
        if let Some(operation) = &operation
            && let Some(receipt) = operation.receipt_or_reserve(false).map_err(ledger_error)?
        {
            return Ok(receipt);
        }
        if !first_sighting {
            return Err(FireReject::Replayed);
        }
        // Definition-drift gate: refuse to fire when this device's replicated
        // copy of the definition's files does not match the fingerprint the
        // sender took of its own copy.
        if !verified.request.definition_hash.is_empty() {
            let local_hash = party_files::rows_hash(&db, &verified.request.party_id)
                .map_err(FireStage::DriftHash.reject())?;
            if local_hash.as_deref() != Some(verified.request.definition_hash.as_str()) {
                return Err(FireReject::OutOfSync);
            }
        }
        // Replicated-but-not-yet-imported rows become the definition that
        // fires: a materialize pass runs before the definition is loaded.
        for line in party_files::materialize(
            &db,
            db.data_dir(),
            &party_files::PartyAuthorPolicy::from_env(),
        ) {
            tracing::info!(target: "standing_parties", "{line}");
        }
        let definition = db
            .load_fire_party_definition(&verified.request.party_id)
            .map_err(FireStage::Definition.reject())?
            .ok_or_else(|| FireReject::UnknownParty(verified.request.party_id.clone()))?;
        if let Some(operation) = &operation
            && let Some(receipt) = operation.receipt_or_reserve(true).map_err(ledger_error)?
        {
            return Ok(receipt);
        }
        let outcome = (self.dispatch)(&db, &definition, &verified.request)
            .map_err(FireStage::Dispatch.reject())?;
        let conversation_id = outcome.conversation_id;
        let local_hex = self.local.to_hex();
        let executed_at = chrono::Utc::now().to_rfc3339();
        let fired_at = (!outcome.isolated_spawn).then_some(executed_at.as_str());
        let party_id = P::Db::party_definition_id(&definition);
        if let Some(timestamp) = fired_at {
            db.set_party_definition_fired(party_id, timestamp)
                .map_err(FireStage::RecordFired.reject())?;
        }
        let receipt = serde_json::json!({
            "conversation_id": conversation_id,
            "appended": outcome.appended,
            "title": db.conversation_title(&conversation_id),
            "party_id": party_id,
            "fired_at": fired_at,
            "device_id": local_hex,
            "requested_by": verified.sender.to_hex(),
        });
        if let Some(operation) = &operation {
            operation.complete(&receipt).map_err(ledger_error)?;
        }
        db.record_firing_receipt(
            party_id,
            "update",
            "Fired via mesh",
            &format!(
                "Fired at {executed_at} on device {local_hex} (requested by device {}); session {conversation_id}.",
                verified.sender.to_hex(),
            ),
        );
        Ok(receipt)
    }
}

/// The `/party-start` router, merged onto the mesh listener beside the crate
/// routes (see [`super::serve::mesh_router`]).
pub fn fire_router<P: MeshPoolHost>(state: Arc<PartyFireState<P>>) -> axum::Router
where
    P::Db: PartyFireDbHost,
{
    axum::Router::new()
        .route(START_ROUTE, axum::routing::post(handle_fire))
        .with_state(state)
}

async fn handle_fire<P: MeshPoolHost>(
    State(state): State<Arc<PartyFireState<P>>>,
    body: axum::body::Bytes,
) -> axum::response::Response
where
    P::Db: PartyFireDbHost,
{
    let outcome = tokio::task::spawn_blocking(move || state.execute(&body)).await;
    match outcome {
        Ok(Ok(value)) => (StatusCode::OK, axum::Json(value)).into_response(),
        Ok(Err(reject)) => {
            let status = reject.status();
            let message = reject.message();
            tracing::warn!(%status, message, "mesh fire request rejected");
            (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "error": FireStage::Join.describe(&error) })),
        )
            .into_response(),
    }
}

/// Why [`send_fire_request`] did not return a body. The requester's error
/// string depends on which one it is: a transport failure names the device
/// that could not be reached; a rejection passes the peer's `stage:/error:`
/// body through untouched.
#[derive(Debug)]
pub enum FireSendError {
    /// Could not connect, or the relay reported an unavailable origin for a
    /// start carrying a stable operation ID.
    Unreachable(String),
    /// The request never completed at the HTTP layer after connecting: TLS,
    /// timeout, response decode, or a reset mid-stream. The peer may have
    /// already started the party.
    Transport(String),
    /// The peer answered with a non-2xx status; `detail` is its `error` body
    /// (`stage: <label>; error: <cause>` for a 500).
    Rejected { status: StatusCode, detail: String },
    /// A failure on this device before anything was sent: fingerprinting
    /// the definition, sealing the envelope, or building the client.
    Other(SqliteError),
}

impl FireSendError {
    /// Whether to retry the operation. A relay response does not prove that
    /// dispatch never happened; retrying it relies on receiver deduplication.
    pub fn safe_to_resend(&self) -> bool {
        match self {
            FireSendError::Unreachable(_) | FireSendError::Other(_) => true,
            FireSendError::Rejected { status, .. } => matches!(status.as_u16(), 409 | 429),
            FireSendError::Transport(_) => false,
        }
    }

    /// The requester-facing error string: which device, at which address,
    /// failed how. `label` is the target's `display_name` when the local
    /// `devices` table has one; `address` is the mesh base URL's host.
    pub fn describe(&self, label: Option<&str>, target_hex: &str, address: &str) -> String {
        let device = match label {
            Some(label) => format!("device \"{label}\" ({address})"),
            None => format!("device {target_hex} ({address})"),
        };
        match self {
            FireSendError::Unreachable(detail) | FireSendError::Transport(detail) => {
                format!("{device} unreachable: {detail}")
            }
            FireSendError::Rejected { status, detail } => {
                format!("{device} rejected fire request ({status}): {detail}")
            }
            FireSendError::Other(error) => format!("{device} fire request failed: {error}"),
        }
    }
}

impl std::fmt::Display for FireSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FireSendError::Unreachable(detail) | FireSendError::Transport(detail) => {
                write!(f, "fire request unreachable: {detail}")
            }
            FireSendError::Rejected { status, detail } => {
                write!(f, "target rejected fire request ({status}): {detail}")
            }
            FireSendError::Other(error) => write!(f, "{error}"),
        }
    }
}

impl From<SqliteError> for FireSendError {
    fn from(error: SqliteError) -> Self {
        FireSendError::Other(error)
    }
}

impl From<FireSendError> for SqliteError {
    fn from(error: FireSendError) -> Self {
        match error {
            FireSendError::Other(error) => error,
            other => SqliteError::Other(other.to_string()),
        }
    }
}

/// The host of a mesh base URL, for error strings; the whole URL when it does
/// not parse.
pub fn base_url_host(base_url: &str) -> String {
    reqwest::Url::parse(base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| base_url.to_string())
}

pub async fn post_signed_envelope(
    base_url: &str,
    route: &str,
    label: &str,
    bytes: Vec<u8>,
) -> Result<serde_json::Value, FireSendError> {
    let response = send_envelope(base_url, route, label, bytes).await?;
    decode_response(response, label, false).await
}

async fn send_envelope(
    base_url: &str,
    route: &str,
    label: &str,
    bytes: Vec<u8>,
) -> Result<reqwest::Response, FireSendError> {
    // A device that is off drops the connection attempt without refusing it.
    // The connect timeout ends that wait as a connect failure (`Unreachable`),
    // before any byte of the request is sent.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| SqliteError::Other(format!("{label} client: {error}")))?;
    client
        .post(format!("{}{route}", base_url.trim_end_matches('/')))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes)
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() {
                FireSendError::Unreachable(error.to_string())
            } else {
                FireSendError::Transport(error.to_string())
            }
        })
}

async fn decode_response(
    response: reqwest::Response,
    label: &str,
    has_operation_id: bool,
) -> Result<serde_json::Value, FireSendError> {
    let status = response.status();
    if has_operation_id && matches!(status.as_u16(), 502 | 503 | 521..=523) {
        return Err(FireSendError::Unreachable(format!(
            "gateway answered {status} for the device"
        )));
    }
    let body: serde_json::Value = response.json().await.map_err(|error| {
        if has_operation_id && status.is_client_error() {
            FireSendError::Rejected {
                status,
                detail: status
                    .canonical_reason()
                    .unwrap_or("request rejected")
                    .into(),
            }
        } else {
            FireSendError::Transport(format!("{label} response decode: {error}"))
        }
    })?;
    if !status.is_success() {
        let detail = body
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown error")
            .to_string();
        return Err(FireSendError::Rejected { status, detail });
    }
    Ok(body)
}

/// Send a sealed fire request to a peer's mesh listener and return its JSON
/// response body.
pub async fn send_fire_request(
    base_url: &str,
    identity: &DeviceIdentity,
    clock: &NodeClock,
    request: &FireRequest,
) -> Result<serde_json::Value, FireSendError> {
    let bytes = seal_fire_request(identity, clock, request)?;
    let response = send_envelope(base_url, START_ROUTE, "start", bytes).await?;
    decode_response(response, "start", request.operation_id.is_some()).await
}
