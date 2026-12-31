use super::replay::{ReplayClaim, ReplayResolution, ReplayStore};
use super::*;
use crate::{
    DeviceBook, DeviceId, DeviceIdentity, ENVELOPE_VERSION, Hlc, OpBody, SignedOp, StoreId,
};
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use axum::routing::post;
use p256::ecdsa::VerifyingKey;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn payload_digest<T: Serialize>(value: &T) -> Result<Vec<u8>, PeerError> {
    let canonical = postcard::to_allocvec(value)?;
    let mut hasher = Sha256::new();
    hasher.update(PAYLOAD_CONTEXT);
    hasher.update(&canonical);
    Ok(hasher.finalize().to_vec())
}

pub fn seal_payload<T: Serialize>(
    store: &str,
    payload: &T,
    identity: &DeviceIdentity,
) -> Result<SignedOp, PeerError> {
    static ENVELOPE_SEQ: AtomicU64 = AtomicU64::new(1);
    let digest = payload_digest(payload)?;
    let hlc = Hlc((now_ms() << 20) | (ENVELOPE_SEQ.fetch_add(1, Ordering::Relaxed) & 0xF_FFFF));
    let body = OpBody {
        v: ENVELOPE_VERSION,
        hlc,
        device: identity.device_id(),
        store: StoreId::new(store).map_err(|_| PeerError::Invalid("bad store id".into()))?,
        payload: digest,
    };
    Ok(SignedOp::seal(body, identity)?)
}

pub(super) fn verify_envelope<T: Serialize>(
    envelope: &SignedOp,
    store: &str,
    inner: &T,
    key: &VerifyingKey,
) -> Result<(), PeerError> {
    if envelope.body.store.as_str() != store || envelope.body.payload != payload_digest(inner)? {
        return Err(PeerError::Unauthenticated);
    }
    envelope.verify(key).map_err(|_| PeerError::Unauthenticated)
}

pub(super) fn verified_device_key<D: DeviceBook>(
    devices: &D,
    device_id: &DeviceId,
    missing_err: impl FnOnce() -> PeerError,
    mismatch_err: impl FnOnce() -> PeerError,
) -> Result<VerifyingKey, PeerError> {
    let sec1 = devices
        .try_key_for_device(device_id)
        .map_err(|_| PeerError::Transport("device book unavailable".into()))?
        .ok_or_else(missing_err)?;
    if DeviceIdentity::device_id_from_sec1(&sec1).ok() != Some(*device_id) {
        return Err(mismatch_err());
    }
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| PeerError::Unauthenticated)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(super) fn frame_envelope<T: Serialize>(
    envelope: &SignedOp,
    payload: &T,
) -> Result<Vec<u8>, PeerError> {
    let frame = (envelope.to_bytes()?, postcard::to_allocvec(payload)?);
    Ok(postcard::to_allocvec(&frame)?)
}

pub(super) fn decode_frame<T: DeserializeOwned>(
    bytes: &[u8],
    max_payload: Option<usize>,
    err: impl Fn(&'static str) -> PeerError,
) -> Result<(SignedOp, T), PeerError> {
    let (envelope_bytes, payload_bytes): (Vec<u8>, Vec<u8>) =
        postcard::from_bytes(bytes).map_err(|_| err("bad reply frame"))?;
    if let Some(limit) = max_payload
        && (envelope_bytes.len() > 512 || payload_bytes.len() > limit)
    {
        return Err(PeerError::Invalid("request frame out of bounds".into()));
    }
    let envelope = SignedOp::from_bytes(&envelope_bytes).map_err(|_| err("bad reply envelope"))?;
    let payload = postcard::from_bytes(&payload_bytes).map_err(|_| err("bad reply payload"))?;
    Ok((envelope, payload))
}

pub fn frame_response(envelope: &SignedOp, payload: &ReplyPayload) -> Result<Vec<u8>, PeerError> {
    frame_envelope(envelope, payload)
}

#[derive(Clone, Debug)]
pub struct VerifiedRequest {
    pub sender: DeviceId,
    pub command: PeerCommand,
}

pub trait PeerHandler: Send + Sync {
    fn handle(
        &self,
        request: VerifiedRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, PeerError>> + Send>,
    >;
}

impl<F, Fut> PeerHandler for F
where
    F: Fn(VerifiedRequest) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<serde_json::Value, PeerError>> + Send + 'static,
{
    fn handle(
        &self,
        request: VerifiedRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, PeerError>> + Send>,
    > {
        Box::pin(self(request))
    }
}

struct ServerState<D> {
    identity: Arc<DeviceIdentity>,
    devices: D,
    handler: Arc<dyn PeerHandler>,
    replays: Arc<ReplayStore>,
    max_skew: Duration,
    served: AtomicU64,
}

pub struct PeerServer<D: DeviceBook> {
    state: Arc<ServerState<D>>,
}

impl<D: DeviceBook> Clone for PeerServer<D> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<D: DeviceBook> PeerServer<D> {
    pub fn new(
        identity: Arc<DeviceIdentity>,
        devices: D,
        handler: Arc<dyn PeerHandler>,
        replay_dir: impl AsRef<Path>,
    ) -> Result<Self, PeerError> {
        Self::with_skew(identity, devices, handler, replay_dir, DEFAULT_MAX_SKEW)
    }

    pub fn with_skew(
        identity: Arc<DeviceIdentity>,
        devices: D,
        handler: Arc<dyn PeerHandler>,
        replay_dir: impl AsRef<Path>,
        max_skew: Duration,
    ) -> Result<Self, PeerError> {
        Ok(Self {
            state: Arc::new(ServerState {
                identity,
                devices,
                handler,
                replays: Arc::new(ReplayStore::open(replay_dir)?),
                max_skew,
                served: AtomicU64::new(0),
            }),
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(ROUTE_PATH, post(peer_route::<D>))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(Arc::clone(&self.state))
    }
}

async fn peer_route<D: DeviceBook>(
    State(state): State<Arc<ServerState<D>>>,
    body: axum::body::Bytes,
) -> Result<Response, PeerError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(PeerError::Invalid("request body too large".into()));
    }
    let (envelope, payload): (SignedOp, RequestPayload) =
        decode_frame(&body, Some(MAX_COMMAND_BYTES), |msg| {
            PeerError::Invalid(msg.replace("reply", "request"))
        })?;
    let reply = handle_request(&state, &envelope, &payload).await?;
    state.served.fetch_add(1, Ordering::Relaxed);
    let mut response = Response::new(axum::body::Body::from(reply));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(response)
}

async fn handle_request<D: DeviceBook>(
    state: &Arc<ServerState<D>>,
    envelope: &SignedOp,
    payload: &RequestPayload,
) -> Result<Vec<u8>, PeerError> {
    if payload.v != PROTOCOL_VERSION {
        return Err(PeerError::Invalid("unsupported protocol version".into()));
    }
    if payload.target != state.identity.device_id() {
        return Err(PeerError::Unauthenticated);
    }
    let skew = state.max_skew.as_millis() as u64;
    let now = now_ms();
    if payload.timestamp_ms > now.saturating_add(skew)
        || now.saturating_sub(payload.timestamp_ms) > skew
    {
        return Err(PeerError::Unauthenticated);
    }
    let key = verified_device_key(
        &state.devices,
        &envelope.body.device,
        || PeerError::Unauthenticated,
        || PeerError::Unauthenticated,
    )?;
    verify_envelope(envelope, REQUEST_STORE, payload, &key)?;
    payload.command.validate()?;

    let read_only = payload.command.is_read_only();
    let claim = if read_only {
        None
    } else {
        match state
            .replays
            .resolve(&envelope.id, PENDING_REPLAY_WAIT)
            .await?
        {
            // The original attempt finished: serve its stored reply verbatim.
            ReplayResolution::Completed(reply) => return Ok(reply),
            // The original attempt is still running and outlasted our wait:
            // tell the client to retry the same request rather than guess.
            ReplayResolution::StillPending => return Err(PeerError::InProgress),
            // Fresh id, or a durable Pending record whose handler is gone
            // (process crash or restart). Request handlers are idempotent on
            // their command, so running it now reconciles the request.
            ReplayResolution::Claimed(claim) => {
                state.replays.admit(&envelope.id)?;
                Some(claim)
            }
        }
    };
    if let Some(claim) = claim {
        // Run the handler in its own task so a client disconnect (a proxy
        // timeout, a dropped tunnel) cannot cancel work that may already be
        // halfway done. The claim lives in the task until the reply is
        // recorded as Completed, so a retry of the same request waits on it
        // or replays its stored reply instead of running the handler twice.
        let task_state = Arc::clone(state);
        let task_envelope = envelope.clone();
        let command = payload.command.clone();
        return match tokio::spawn(execute_request(
            task_state,
            task_envelope,
            command,
            Some(claim),
        ))
        .await
        {
            Ok(result) => result,
            Err(join) => Err(PeerError::Handler(format!(
                "peer request handler stopped unexpectedly: {join}"
            ))),
        };
    }
    execute_request(
        Arc::clone(state),
        envelope.clone(),
        payload.command.clone(),
        None,
    )
    .await
}

/// Run the verified command and, when `claim` is held, durably record its
/// reply so a duplicate or reconnecting client replays it verbatim.
async fn execute_request<D: DeviceBook>(
    state: Arc<ServerState<D>>,
    envelope: SignedOp,
    command: PeerCommand,
    claim: Option<ReplayClaim>,
) -> Result<Vec<u8>, PeerError> {
    let verified = VerifiedRequest {
        sender: envelope.body.device,
        command,
    };
    let reply_payload = match state.handler.handle(verified).await {
        Ok(value) => ReplyPayload {
            v: PROTOCOL_VERSION,
            request_id: envelope.id,
            requester: envelope.body.device,
            error: None,
            payload: Some(value),
        },
        // Still-working is transient: do not seal it into the replay store;
        // release the claim and let the retry run the handler again.
        Err(error @ PeerError::InProgress) => return Err(error),
        Err(error) => ReplyPayload {
            v: PROTOCOL_VERSION,
            request_id: envelope.id,
            requester: envelope.body.device,
            error: Some(error.to_string()),
            payload: None,
        },
    };
    let encoded = postcard::to_allocvec(&reply_payload)?;
    if encoded.len() > MAX_REPLY_BYTES {
        return Err(PeerError::Handler("reply payload too large".into()));
    }
    let reply_envelope = seal_payload(REPLY_STORE, &reply_payload, &state.identity)?;
    let reply_bytes = frame_response(&reply_envelope, &reply_payload)?;
    if claim.is_some() {
        state.replays.complete(&envelope.id, reply_bytes.clone())?;
    }
    drop(claim);
    Ok(reply_bytes)
}
