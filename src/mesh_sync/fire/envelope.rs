//! Cryptographic sealing, verification, and rejection types for signed party-fire envelopes.

use axum::http::StatusCode;
use serde::Serialize;

use super::{FIRE_MAX_SKEW, FIRE_STORE_ID, FireRequest};
use crate::mesh_sync::device_book;
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::sqlite::SqliteError;
use crate::{
    DeviceId, DeviceIdentity, ENVELOPE_VERSION, NodeClock, OpBody, OpId, SignedOp, StoreId,
};

pub enum EnvelopeError {
    Malformed(String),
    Unauthorized(String),
    Registry(SqliteError),
}

pub fn seal_signed_envelope<T: Serialize>(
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

pub fn verify_signed_envelope(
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
    // An agent identity replicates but never schedules work onto this machine.
    let agent = pool
        .get()
        .map_err(FireStage::Pool.reject())?
        .agent_id_for_device(&op.body.device.to_hex())
        .map_err(FireStage::Registry.reject())?;
    if agent.is_some() {
        return Err(FireReject::Unauthorized(
            "sender is an agent device".to_string(),
        ));
    }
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
