//! Signed fire-now requests between mesh peers.
//!
//! `proxy party fire <id>` on a device that is not the definition's target
//! forwards the fire as a **signed request** to the target's mesh listener:
//! `POST /party-fire`, body = the canonical bytes of a [`SignedOp`] envelope in
//! the transport-only `partyfire` store. The envelope reuses the op-log's
//! signing context and codec -- the same P-256 device identity that signs
//! replication ops signs fire requests -- so the receiving side verifies it
//! against exactly the trust state it already holds: the trusted-only device
//! registry loaded from the `devices` table ([`super::device_book`]). These
//! envelopes never enter the oplog; the op id doubles as a replay nonce.
//!
//! Checks on receipt, in order: envelope decodes; store is `partyfire`; sender
//! is a **trusted** device with a known key; signature verifies; the request
//! names *this* device as the target (a request signed for peer X cannot be
//! replayed at peer Y); the issue timestamp is within the skew window; the op
//! id has not been seen before (replay of the identical bytes -- the seen-set
//! is persisted beside the database, so a process restart inside the window
//! does not forget it, and entries are retained for twice the skew so a
//! sender clock running ahead cannot outlive them); and the sender's
//! fingerprint of the definition's files matches this device's replicated
//! copy, so a fire refuses loudly instead of executing a stale definition.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{
    DeviceId, DeviceIdentity, ENVELOPE_VERSION, NodeClock, OpBody, OpId, SignedOp, StoreId,
};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;

use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::sqlite::SqliteError;
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FireOutcome {
    pub conversation_id: String,
    pub appended: bool,
    pub isolated_spawn: bool,
}

pub trait PartyFireDbHost: crate::mesh_sync::host::MeshDbHost {
    type PartyDef: Send + Sync + 'static;

    fn load_fire_party_definition(
        &self,
        party_id: &str,
    ) -> Result<Option<Self::PartyDef>, SqliteError>;

    fn party_definition_id(def: &Self::PartyDef) -> &str;

    fn set_party_definition_fired(&self, party_id: &str, fired_at: &str)
    -> Result<(), SqliteError>;

    fn conversation_title(&self, conversation_id: &str) -> Option<String>;

    fn record_firing_receipt(&self, _party_id: &str, _kind: &str, _title: &str, _summary: &str) {}
}

use crate::mesh_sync::{device_book, party_files};

/// Transport-only store namespace for fire-request envelopes. Never logged;
/// the pull path would treat it as an unknown store and stop, which is
/// correct -- fire requests are not replication ops.
pub const FIRE_STORE_ID: &str = "partyfire";

/// The mesh route a start request posts to, mounted beside `/identity`/`/ops`
/// on the unified listener (outside the loopback/bearer middleware, like every
/// mesh route -- authentication is the device signature).
pub const START_ROUTE: &str = "/party-start";

/// Maximum |now - issued_at| a request may carry. Bounds how long captured
/// bytes stay usable; the seen-set below closes the window for exact replays.
pub const FIRE_MAX_SKEW: Duration = Duration::from_secs(300);

/// The signed payload: which party to fire, on which device.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FireRequest {
    pub party_id: String,
    /// The intended executor's device id (lowercase hex). Verified against the
    /// receiving device so an envelope cannot be re-aimed at another peer.
    pub target_device: String,
    /// Sender wall clock, unix milliseconds.
    pub issued_at_ms: u64,
    /// The sender's [`party_files::rows_hash`] of the definition's
    /// files. The target refuses the fire when its own replicated copy hashes
    /// differently -- an author edit that has not replicated yet -- instead of
    /// silently running the previous definition. Empty skips the check (the
    /// sender holds no rows for the party).
    pub definition_hash: String,
    /// The request this firing carries out (`proxy party fire -p`), posted as
    /// the kickoff ahead of the party's standing context. `None` fires the
    /// playbook alone.
    pub prompt: Option<String>,
    /// Optional custom session title (`POST /<slug>` JSON `title` or CLI
    /// `--title`). `None` falls back to the standing party's default title
    /// numbering. Appended after `prompt`, see [`FireRequest::decode`].
    pub title: Option<String>,
    /// Optional git ref override (`--base-ref`) for the party's worksite on
    /// this firing. Appended after `title`, see [`FireRequest::decode`].
    pub base_ref: Option<String>,
    /// Optional deterministic conversation id (`--conversation-id`) for
    /// upserting into an existing party session. Appended after `base_ref`,
    /// see [`FireRequest::decode`].
    pub conversation_id: Option<String>,
    /// Optional portable worksite source URI (`source`, e.g. git URL,
    /// `github:owner/repo`, or `file://...`) for this firing. Appended after
    /// `conversation_id`, see [`FireRequest::decode`].
    pub source: Option<String>,
    /// Optional parent conversation id for child-party lineage / inheritance.
    pub parent_conversation_id: Option<String>,
}

impl FireRequest {
    /// A request stamped with the current time.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        party_id: &str,
        target_device: &str,
        definition_hash: &str,
        prompt: Option<String>,
        title: Option<String>,
        base_ref: Option<String>,
        conversation_id: Option<String>,
        source: Option<String>,
        parent_conversation_id: Option<String>,
    ) -> Self {
        let trim_opt = |opt: Option<String>| {
            opt.map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };
        Self {
            party_id: party_id.to_string(),
            target_device: target_device.to_string(),
            issued_at_ms: unix_ms(),
            definition_hash: definition_hash.to_string(),
            prompt,
            title: trim_opt(title),
            base_ref: trim_opt(base_ref),
            conversation_id: trim_opt(conversation_id),
            source: trim_opt(source),
            parent_conversation_id: trim_opt(parent_conversation_id),
        }
    }

    /// Decode a postcard payload. Postcard is positional and `title`,
    /// `base_ref`, `conversation_id`, and `source` were appended after the
    /// first five fields shipped, so a payload from an older peer ends early:
    /// read the original five, then each optional trailing field only when
    /// bytes remain.
    pub fn decode(payload: &[u8]) -> postcard::Result<Self> {
        let ((party_id, target_device, issued_at_ms, definition_hash, prompt), rest) =
            postcard::take_from_bytes::<(String, String, u64, String, Option<String>)>(payload)?;
        let (title, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (base_ref, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (conversation_id, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (source, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (parent_conversation_id, _) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        Ok(Self {
            party_id,
            target_device,
            issued_at_ms,
            definition_hash,
            prompt,
            title,
            base_ref,
            conversation_id,
            source,
            parent_conversation_id,
        })
    }
}

pub(super) enum EnvelopeError {
    Malformed(String),
    Unauthorized(String),
    Registry(SqliteError),
}

pub(super) fn seal_signed_envelope<T: Serialize>(
    identity: &DeviceIdentity,
    clock: &NodeClock,
    store_id: &str,
    label: &str,
    request: &T,
) -> Result<Vec<u8>, SqliteError> {
    let payload = postcard::to_allocvec(request)
        .map_err(|error| SqliteError::Other(format!("encode {label} request: {error}")))?;
    let body = OpBody {
        v: ENVELOPE_VERSION,
        hlc: clock.now(),
        device: identity.device_id(),
        store: StoreId::new(store_id)
            .map_err(|error| SqliteError::Other(format!("{label} store id: {error}")))?,
        payload,
    };
    SignedOp::seal(body, identity)
        .map_err(|error| SqliteError::Other(format!("seal {label} request: {error}")))?
        .to_bytes()
        .map_err(|error| SqliteError::Other(format!("encode {label} envelope: {error}")))
}

pub(super) fn verify_signed_envelope(
    pool: &impl MeshPoolHost,
    store_id: &str,
    bytes: &[u8],
) -> Result<SignedOp, EnvelopeError> {
    let op = SignedOp::from_bytes(bytes)
        .map_err(|error| EnvelopeError::Malformed(format!("envelope: {error}")))?;
    if op.body.store.as_str() != store_id {
        return Err(EnvelopeError::Malformed(format!(
            "unexpected store '{}'",
            op.body.store.as_str()
        )));
    }
    let registry = device_book::load_registry(pool).map_err(EnvelopeError::Registry)?;
    let Some(key) = registry.key_for(&op.body.device) else {
        return Err(EnvelopeError::Unauthorized(
            "sender is not a trusted device".to_string(),
        ));
    };
    op.verify(key)
        .map_err(|_| EnvelopeError::Unauthorized("signature verification failed".to_string()))?;
    Ok(op)
}

/// Seal a fire request into canonical envelope bytes ready to POST.
pub fn seal_fire_request(
    identity: &DeviceIdentity,
    clock: &NodeClock,
    request: &FireRequest,
) -> Result<Vec<u8>, SqliteError> {
    seal_signed_envelope(identity, clock, FIRE_STORE_ID, "fire", request)
}

/// A fire request that passed every trust check.
#[derive(Debug)]
pub struct VerifiedFire {
    pub request: FireRequest,
    pub sender: DeviceId,
    pub envelope_id: OpId,
}

/// Rejection reasons, mapped onto HTTP statuses by the route handler. All
/// trust failures collapse into `Unauthorized` so a probe cannot distinguish
/// "unknown device" from "bad signature".
#[derive(Debug)]
pub enum FireReject {
    Malformed(String),
    Unauthorized(String),
    Stale,
    Replayed,
    OutOfSync,
    UnknownParty(String),
    /// A receiving-side failure after the trust checks passed. `stage` names
    /// the step that failed so a 500 body tells the requester *where* the
    /// fire died (registry load, pool, drift gate, definition load, the
    /// dispatch itself, or recording the firing).
    Internal {
        stage: FireStage,
        error: SqliteError,
    },
}

/// The receiving-side step a [`FireReject::Internal`] failed at. Rendered in
/// the 500 body as `stage: <label>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FireStage {
    /// Loading the trusted device registry.
    Registry,
    /// Taking a database connection from the pool.
    Pool,
    /// Fingerprinting the local copy of the definition for the drift gate.
    DriftHash,
    /// Loading the party definition row.
    Definition,
    /// Running the party (the dispatch seam).
    Dispatch,
    /// Recording the firing on the definition row.
    RecordFired,
    /// Joining the blocking task that ran the fire.
    Join,
}

impl FireStage {
    pub fn label(self) -> &'static str {
        match self {
            FireStage::Registry => "registry",
            FireStage::Pool => "pool",
            FireStage::DriftHash => "drift-hash",
            FireStage::Definition => "definition",
            FireStage::Dispatch => "dispatch",
            FireStage::RecordFired => "record-fired",
            FireStage::Join => "join",
        }
    }

    /// Render a failure at this stage the way the 500 body carries it.
    pub fn describe(self, error: &dyn std::fmt::Display) -> String {
        format!("stage: {}; error: {error}", self.label())
    }

    /// The `map_err` adapter for a step at this stage.
    pub fn reject(self) -> impl Fn(SqliteError) -> FireReject {
        move |error| FireReject::Internal { stage: self, error }
    }
}

impl std::fmt::Display for FireStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

impl FireReject {
    pub fn status(&self) -> StatusCode {
        match self {
            FireReject::Malformed(_) => StatusCode::BAD_REQUEST,
            FireReject::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            FireReject::Stale | FireReject::Replayed | FireReject::OutOfSync => {
                StatusCode::CONFLICT
            }
            FireReject::UnknownParty(_) => StatusCode::NOT_FOUND,
            FireReject::Internal { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn message(&self) -> String {
        match self {
            FireReject::Malformed(detail) => format!("malformed fire request: {detail}"),
            FireReject::Unauthorized(detail) => format!("fire request not authorized: {detail}"),
            FireReject::Stale => "fire request outside the freshness window".to_string(),
            FireReject::Replayed => "fire request replayed".to_string(),
            FireReject::OutOfSync => {
                "target's copy of the party definition is out of sync with the requester; \
                 wait for replication and retry"
                    .to_string()
            }
            FireReject::UnknownParty(id) => format!("unknown party definition '{id}'"),
            FireReject::Internal { stage, error } => stage.describe(error),
        }
    }
}

/// Verify envelope bytes against this device's trust state. Pure with respect
/// to dispatch: callers decide what a verified fire does.
pub fn verify_fire_request(
    pool: &impl MeshPoolHost,
    local: &DeviceId,
    bytes: &[u8],
    now_ms: u64,
) -> Result<VerifiedFire, FireReject> {
    let op = verify_signed_envelope(pool, FIRE_STORE_ID, bytes).map_err(|err| match err {
        EnvelopeError::Malformed(detail) => FireReject::Malformed(detail),
        EnvelopeError::Unauthorized(detail) => FireReject::Unauthorized(detail),
        EnvelopeError::Registry(error) => FireStage::Registry.reject()(error),
    })?;
    let request = FireRequest::decode(&op.body.payload)
        .map_err(|error| FireReject::Malformed(format!("payload: {error}")))?;
    if request.target_device != local.to_hex() {
        return Err(FireReject::Unauthorized(
            "request targets a different device".to_string(),
        ));
    }
    if now_ms.abs_diff(request.issued_at_ms) > FIRE_MAX_SKEW.as_millis() as u64 {
        return Err(FireReject::Stale);
    }
    Ok(VerifiedFire {
        request,
        sender: op.body.device,
        envelope_id: op.id,
    })
}

/// What executes a verified fire: given the definition, optional request
/// prompt, optional session title, optional worksite `base_ref`, optional
/// `conversation_id`, and optional portable worksite `source`, run it and
/// return the fire outcome.
/// Production wraps [`crate::party::recurrence::fire_standing_party`];
/// tests substitute a recorder.
pub type FireDispatch<D> = dyn Fn(&D, &<D as PartyFireDbHost>::PartyDef, &FireRequest) -> Result<FireOutcome, SqliteError>
    + Send
    + Sync;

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

    pub(super) fn record_first_sighting(&self, id: OpId) -> bool {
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
        if !self.record_first_sighting(verified.envelope_id) {
            return Err(FireReject::Replayed);
        }
        let db = self.pool.get().map_err(FireStage::Pool.reject())?;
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
        let outcome = (self.dispatch)(&db, &definition, &verified.request)
            .map_err(FireStage::Dispatch.reject())?;
        let conversation_id = outcome.conversation_id;
        if !outcome.isolated_spawn {
            db.set_party_definition_fired(
                P::Db::party_definition_id(&definition),
                &chrono::Utc::now().to_rfc3339(),
            )
            .map_err(FireStage::RecordFired.reject())?;
        }
        let session_title = db.conversation_title(&conversation_id);
        let local_hex = self.local.to_hex();
        db.record_firing_receipt(
            P::Db::party_definition_id(&definition),
            "update",
            "Fired via mesh",
            &format!(
                "Fired at {} on device {local_hex} (requested by device {}); session {conversation_id}.",
                chrono::Utc::now().to_rfc3339(),
                verified.sender.to_hex(),
            ),
        );
        Ok(serde_json::json!({
            "conversation_id": conversation_id,
            "appended": outcome.appended,
            "title": session_title,
            "party_id": P::Db::party_definition_id(&definition),
            "device_id": local_hex,
            "requested_by": verified.sender.to_hex(),
        }))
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
    /// The request never completed at the HTTP layer: connect, TLS, timeout,
    /// or a reset mid-stream. The peer may not have seen it.
    Transport(String),
    /// The peer answered with a non-2xx status; `detail` is its `error` body
    /// (`stage: <label>; error: <cause>` for a 500).
    Rejected { status: StatusCode, detail: String },
    /// Sealing the envelope, building the client, or decoding a response.
    Other(SqliteError),
}

impl FireSendError {
    /// The requester-facing error string: which device, at which address,
    /// failed how. `label` is the target's `display_name` when the local
    /// `devices` table has one; `address` is the mesh base URL's host.
    pub fn describe(&self, label: Option<&str>, target_hex: &str, address: &str) -> String {
        let device = match label {
            Some(label) => format!("device \"{label}\" ({address})"),
            None => format!("device {target_hex} ({address})"),
        };
        match self {
            FireSendError::Transport(detail) => format!("{device} unreachable: {detail}"),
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
            FireSendError::Transport(detail) => write!(f, "fire request unreachable: {detail}"),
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

pub(super) async fn post_signed_envelope(
    base_url: &str,
    route: &str,
    label: &str,
    bytes: Vec<u8>,
) -> Result<serde_json::Value, FireSendError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| SqliteError::Other(format!("{label} client: {error}")))?;
    let response = client
        .post(format!("{}{route}", base_url.trim_end_matches('/')))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes)
        .send()
        .await
        .map_err(|error| FireSendError::Transport(error.to_string()))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|error| SqliteError::Other(format!("{label} response decode: {error}")))?;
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
    post_signed_envelope(base_url, START_ROUTE, "start", bytes).await
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}
