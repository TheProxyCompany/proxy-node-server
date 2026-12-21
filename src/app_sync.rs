//! Scoped App OpLog sync engine (`/sync/v1/docs/{namespace}/{doc_id}`).
//!
//! Stores application CRDT/state operations inside the existing signed replication
//! envelope (`SignedOp`) under store `app.<namespace>`, with `table_name = doc_id`
//! and `row_pk = entity_key`. Supports pull catch-up, batch append (pre-signed or
//! OAuth-delegated host sealing), SSE live tailing via `HeadWatch`, ephemeral
//! presence fan-out, and checkpoint snapshot pointers.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::HeadWatch;
use crate::hlc::Hlc;
use crate::identity::DeviceId;
use crate::net::gate::TunnelPrincipal;
use crate::net::{decode_order_key, encode_order_key};
use crate::op::{OrderKey, SignedOp};
use crate::pull::MAX_OP_PAYLOAD_BYTES;
use crate::scope::{app_store_id, is_valid_app_namespace};

pub const APP_OP_SCHEMA_V: u16 = 1;
pub const MAX_BATCH_OPS: usize = 64;
pub const DEFAULT_PULL_OPS_LIMIT: usize = 256;
pub const MAX_PULL_OPS_LIMIT: usize = 256;
pub const MAX_DOC_ID_LEN: usize = 128;
pub const MAX_ENTITY_KEY_LEN: usize = 256;
pub const MAX_PRESENCE_BYTES: usize = 16 * 1024;
pub const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const PRESENCE_CHANNEL_CAP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppOpKind {
    Data,
    Acl,
    Checkpoint,
}

/// Application operation payload sealed inside `SignedOp.body.payload` using
/// canonical postcard encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppOpPayload {
    pub schema_v: u16,
    pub doc_id: String,
    pub op_kind: AppOpKind,
    pub entity_key: String,
    pub parents: Vec<[u8; 32]>,
    pub actor: String,
    pub blob_refs: Vec<String>,
    pub body: Vec<u8>,
}

impl AppOpPayload {
    pub fn encode_bytes(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("encode app op payload: {e}"))
    }

    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("decode app op payload: {e}"))
    }

    pub fn validate(&self, expected_doc_id: &str) -> Result<(), AppSyncError> {
        if self.schema_v != APP_OP_SCHEMA_V {
            return Err(AppSyncError::BadRequest(format!(
                "unsupported app op schema_v {}",
                self.schema_v
            )));
        }
        if self.doc_id != expected_doc_id {
            return Err(AppSyncError::BadRequest(format!(
                "payload doc_id '{}' does not match route doc_id '{expected_doc_id}'",
                self.doc_id
            )));
        }
        if self.entity_key.is_empty() || self.entity_key.len() > MAX_ENTITY_KEY_LEN {
            return Err(AppSyncError::BadRequest(
                "entity_key must be 1..=256 bytes".to_string(),
            ));
        }
        if self.actor.trim().is_empty() || self.actor.len() > 256 {
            return Err(AppSyncError::BadRequest(
                "actor must be non-empty and <= 256 bytes".to_string(),
            ));
        }
        if self.body.len() > MAX_OP_PAYLOAD_BYTES {
            return Err(AppSyncError::PayloadTooLarge(format!(
                "app op body exceeds {} bytes",
                MAX_OP_PAYLOAD_BYTES
            )));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum AppSyncError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    PayloadTooLarge(String),
    Internal(String),
}

impl IntoResponse for AppSyncError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
            Self::PayloadTooLarge(msg) => (StatusCode::PAYLOAD_TOO_LARGE, msg),
            Self::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
        };
        (
            status,
            Json(serde_json::json!({
                "ok": false,
                "error": message,
            })),
        )
            .into_response()
    }
}

/// Host storage and identity seam implemented by `grand-central` (or any node host).
pub trait AppSyncBackend: Send + Sync + 'static {
    fn doc_ops_since(
        &self,
        store_id: &str,
        doc_id: &str,
        after: Option<OrderKey>,
        limit: usize,
    ) -> Result<Vec<(OrderKey, SignedOp, Vec<u8>)>, AppSyncError>;

    fn doc_head(&self, store_id: &str, doc_id: &str) -> Result<Option<OrderKey>, AppSyncError>;

    fn latest_checkpoint(
        &self,
        store_id: &str,
        doc_id: &str,
    ) -> Result<Option<(OrderKey, SignedOp, Vec<u8>)>, AppSyncError>;

    fn verify_acl(
        &self,
        store_id: &str,
        doc_id: &str,
        actor: &str,
        kind: AppOpKind,
        oauth_scope: Option<&str>,
    ) -> Result<(), AppSyncError>;

    fn check_hlc_drift(&self, hlc: Hlc, from: &DeviceId) -> Result<(), AppSyncError>;

    fn verify_and_append_signed(
        &self,
        store_id: &str,
        doc_id: &str,
        op: SignedOp,
        payload: &AppOpPayload,
    ) -> Result<bool, AppSyncError>;

    fn seal_and_append_payload(
        &self,
        store_id: &str,
        doc_id: &str,
        payload: AppOpPayload,
    ) -> Result<(SignedOp, bool), AppSyncError>;

    fn head_watch(&self) -> HeadWatch;

    fn publish_head(&self, head: OrderKey);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresenceEvent {
    pub namespace: String,
    pub doc_id: String,
    pub actor: String,
    pub state: serde_json::Value,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    pub ts_ms: u64,
}

#[derive(Default)]
struct PresenceHub {
    channels: Mutex<HashMap<(String, String), broadcast::Sender<PresenceEvent>>>,
}

impl PresenceHub {
    fn subscribe(&self, namespace: &str, doc_id: &str) -> broadcast::Receiver<PresenceEvent> {
        let mut guard = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, tx| tx.receiver_count() > 0);
        let key = (namespace.to_string(), doc_id.to_string());
        if let Some(tx) = guard.get(&key) {
            return tx.subscribe();
        }
        let (tx, rx) = broadcast::channel(PRESENCE_CHANNEL_CAP);
        guard.insert(key, tx);
        rx
    }

    fn publish(&self, event: PresenceEvent) -> usize {
        let mut guard = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let key = (event.namespace.clone(), event.doc_id.clone());
        let count = if let Some(tx) = guard.get(&key) {
            tx.send(event).unwrap_or(0)
        } else {
            0
        };
        guard.retain(|_, tx| tx.receiver_count() > 0);
        count
    }
}

#[derive(Clone)]
pub struct AppSyncState {
    backend: Arc<dyn AppSyncBackend>,
    presence: Arc<PresenceHub>,
}

impl AppSyncState {
    pub fn new(backend: Arc<dyn AppSyncBackend>) -> Self {
        Self {
            backend,
            presence: Arc::new(PresenceHub::default()),
        }
    }
}

/// Build the Axum router for `/sync/v1/docs`.
pub fn router(backend: Arc<dyn AppSyncBackend>) -> Router {
    let state = AppSyncState::new(backend);
    Router::new()
        .route("/{namespace}/{doc_id}/ops", get(get_ops).post(post_ops))
        .route("/{namespace}/{doc_id}/stream", get(stream_doc))
        .route("/{namespace}/{doc_id}/presence", post(post_presence))
        .route("/{namespace}/{doc_id}/snapshot", get(get_snapshot))
        .with_state(state)
}

pub fn is_valid_doc_id(doc_id: &str) -> bool {
    let bytes = doc_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_DOC_ID_LEN
        && bytes
            .iter()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

fn validate_route_ids(namespace: &str, doc_id: &str) -> Result<String, AppSyncError> {
    if !is_valid_app_namespace(namespace) {
        return Err(AppSyncError::BadRequest(format!(
            "invalid app namespace '{namespace}'"
        )));
    }
    if !is_valid_doc_id(doc_id) {
        return Err(AppSyncError::BadRequest(format!(
            "invalid doc_id '{doc_id}'"
        )));
    }
    app_store_id(namespace).map_err(AppSyncError::BadRequest)
}

fn parse_after_cursor(raw: Option<&str>) -> Result<Option<OrderKey>, AppSyncError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    decode_order_key(raw)
        .map(Some)
        .ok_or_else(|| AppSyncError::BadRequest("invalid after cursor".to_string()))
}

#[derive(Debug, Deserialize)]
struct PullOpsQuery {
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct StreamQuery {
    #[serde(default)]
    after: Option<String>,
}

#[derive(Debug, Serialize)]
struct WireAppOpPayload {
    schema_v: u16,
    doc_id: String,
    op_kind: AppOpKind,
    entity_key: String,
    parents: Vec<String>,
    actor: String,
    blob_refs: Vec<String>,
    body_b64: String,
}

#[derive(Debug, Serialize)]
struct WireAppOp {
    op_id: String,
    order_key: String,
    hlc: u64,
    device_id: String,
    envelope_b64: String,
    payload: WireAppOpPayload,
}

fn to_wire_op(key: &OrderKey, op: &SignedOp, envelope: &[u8]) -> Result<WireAppOp, AppSyncError> {
    let payload = AppOpPayload::decode_bytes(&op.body.payload).map_err(AppSyncError::Internal)?;
    Ok(WireAppOp {
        op_id: op.id.to_hex(),
        order_key: encode_order_key(key),
        hlc: op.body.hlc.0,
        device_id: op.body.device.to_hex(),
        envelope_b64: BASE64.encode(envelope),
        payload: WireAppOpPayload {
            schema_v: payload.schema_v,
            doc_id: payload.doc_id,
            op_kind: payload.op_kind,
            entity_key: payload.entity_key,
            parents: payload.parents.iter().map(hex::encode).collect(),
            actor: payload.actor,
            blob_refs: payload.blob_refs,
            body_b64: BASE64.encode(&payload.body),
        },
    })
}

async fn get_ops(
    State(state): State<AppSyncState>,
    Path((namespace, doc_id)): Path<(String, String)>,
    Query(query): Query<PullOpsQuery>,
) -> Result<Json<serde_json::Value>, AppSyncError> {
    let store_id = validate_route_ids(&namespace, &doc_id)?;
    let after = parse_after_cursor(query.after.as_deref())?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PULL_OPS_LIMIT)
        .clamp(1, MAX_PULL_OPS_LIMIT);

    let backend = Arc::clone(&state.backend);
    let store_for_read = store_id.clone();
    let doc_for_read = doc_id.clone();
    let (rows, head) = tokio::task::spawn_blocking(move || {
        // Fetch limit + 1 to detect whether more ops remain cleanly.
        let rows = backend.doc_ops_since(&store_for_read, &doc_for_read, after, limit + 1)?;
        let head = backend.doc_head(&store_for_read, &doc_for_read)?;
        Ok::<_, AppSyncError>((rows, head))
    })
    .await
    .map_err(|e| AppSyncError::Internal(format!("doc_ops_since join: {e}")))??;

    let has_more = rows.len() > limit;
    let slice = if has_more { &rows[..limit] } else { &rows[..] };
    let mut ops = Vec::with_capacity(slice.len());
    for (key, op, envelope) in slice {
        ops.push(to_wire_op(key, op, envelope)?);
    }
    let next = slice.last().map(|(key, _, _)| encode_order_key(key));
    let head_hex = head.as_ref().map(encode_order_key);

    Ok(Json(serde_json::json!({
        "ok": true,
        "namespace": namespace,
        "doc_id": doc_id,
        "ops": ops,
        "next": next,
        "head": head_hex,
        "has_more": has_more,
    })))
}

#[derive(Debug, Deserialize)]
struct PostOpsBody {
    ops: Vec<IncomingOp>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IncomingOp {
    Signed {
        envelope_b64: String,
    },
    Delegated {
        payload: IncomingPayload,
    },
    DelegatedFlat(IncomingPayload),
}

#[derive(Debug, Deserialize)]
struct IncomingPayload {
    #[serde(default = "default_schema_v")]
    schema_v: u16,
    #[serde(default)]
    doc_id: Option<String>,
    op_kind: AppOpKind,
    entity_key: String,
    #[serde(default)]
    parents: Vec<String>,
    actor: String,
    #[serde(default)]
    blob_refs: Vec<String>,
    #[serde(default)]
    body_b64: String,
}

fn default_schema_v() -> u16 {
    APP_OP_SCHEMA_V
}

impl IncomingPayload {
    fn into_payload(self, route_doc_id: &str) -> Result<AppOpPayload, AppSyncError> {
        let mut parents = Vec::with_capacity(self.parents.len());
        for hex_parent in &self.parents {
            let bytes = hex::decode(hex_parent.trim())
                .map_err(|_| AppSyncError::BadRequest(format!("invalid parent hex '{hex_parent}'")))?;
            let arr = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                AppSyncError::BadRequest(format!("parent '{hex_parent}' must be 32 bytes"))
            })?;
            parents.push(arr);
        }
        let body = if self.body_b64.is_empty() {
            Vec::new()
        } else {
            BASE64
                .decode(self.body_b64.trim())
                .map_err(|e| AppSyncError::BadRequest(format!("invalid body_b64: {e}")))?
        };
        let payload = AppOpPayload {
            schema_v: self.schema_v,
            doc_id: self.doc_id.unwrap_or_else(|| route_doc_id.to_string()),
            op_kind: self.op_kind,
            entity_key: self.entity_key,
            parents,
            actor: self.actor,
            blob_refs: self.blob_refs,
            body,
        };
        payload.validate(route_doc_id)?;
        Ok(payload)
    }
}

#[derive(Debug, Serialize)]
struct AcceptedOp {
    op_id: String,
    order_key: String,
    inserted: bool,
}

async fn post_ops(
    State(state): State<AppSyncState>,
    Path((namespace, doc_id)): Path<(String, String)>,
    principal: Option<Extension<TunnelPrincipal>>,
    Json(body): Json<PostOpsBody>,
) -> Result<Json<serde_json::Value>, AppSyncError> {
    let store_id = validate_route_ids(&namespace, &doc_id)?;
    if body.ops.is_empty() || body.ops.len() > MAX_BATCH_OPS {
        return Err(AppSyncError::BadRequest(format!(
            "ops batch must contain 1..={MAX_BATCH_OPS} items"
        )));
    }
    let oauth_scope = match principal.map(|Extension(p)| p) {
        Some(TunnelPrincipal::OAuth { scope }) => scope,
        _ => None,
    };

    let backend = Arc::clone(&state.backend);
    let store_for_write = store_id.clone();
    let doc_for_write = doc_id.clone();
    let incoming = body.ops;

    let (accepted, head) = tokio::task::spawn_blocking(move || {
        let mut accepted = Vec::with_capacity(incoming.len());
        let mut max_inserted_head: Option<OrderKey> = None;

        for item in incoming {
            match item {
                IncomingOp::Signed { envelope_b64 } => {
                    let bytes = BASE64
                        .decode(envelope_b64.trim())
                        .map_err(|e| AppSyncError::BadRequest(format!("invalid envelope_b64: {e}")))?;
                    let op = SignedOp::from_bytes(&bytes)
                        .map_err(|e| AppSyncError::BadRequest(format!("invalid SignedOp: {e}")))?;
                    if op.body.store.as_str() != store_for_write {
                        return Err(AppSyncError::BadRequest(format!(
                            "SignedOp store '{}' does not match '{store_for_write}'",
                            op.body.store.as_str()
                        )));
                    }
                    let payload = AppOpPayload::decode_bytes(&op.body.payload)
                        .map_err(AppSyncError::BadRequest)?;
                    payload.validate(&doc_for_write)?;
                    backend.check_hlc_drift(op.body.hlc, &op.body.device)?;
                    backend.verify_acl(
                        &store_for_write,
                        &doc_for_write,
                        &payload.actor,
                        payload.op_kind,
                        oauth_scope.as_deref(),
                    )?;
                    let key = op.order_key();
                    let op_id = op.id.to_hex();
                    let inserted = backend.verify_and_append_signed(
                        &store_for_write,
                        &doc_for_write,
                        op,
                        &payload,
                    )?;
                    if inserted && max_inserted_head.is_none_or(|cur| key > cur) {
                        max_inserted_head = Some(key);
                    }
                    accepted.push(AcceptedOp {
                        op_id,
                        order_key: encode_order_key(&key),
                        inserted,
                    });
                }
                IncomingOp::Delegated { payload } | IncomingOp::DelegatedFlat(payload) => {
                    let payload = payload.into_payload(&doc_for_write)?;
                    backend.verify_acl(
                        &store_for_write,
                        &doc_for_write,
                        &payload.actor,
                        payload.op_kind,
                        oauth_scope.as_deref(),
                    )?;
                    let (op, inserted) =
                        backend.seal_and_append_payload(&store_for_write, &doc_for_write, payload)?;
                    let key = op.order_key();
                    if inserted && max_inserted_head.is_none_or(|cur| key > cur) {
                        max_inserted_head = Some(key);
                    }
                    accepted.push(AcceptedOp {
                        op_id: op.id.to_hex(),
                        order_key: encode_order_key(&key),
                        inserted,
                    });
                }
            }
        }

        if let Some(new_head) = max_inserted_head {
            backend.publish_head(new_head);
        }
        let head = backend.doc_head(&store_for_write, &doc_for_write)?;
        Ok::<_, AppSyncError>((accepted, head))
    })
    .await
    .map_err(|e| AppSyncError::Internal(format!("post_ops join: {e}")))??;

    Ok(Json(serde_json::json!({
        "ok": true,
        "namespace": namespace,
        "doc_id": doc_id,
        "accepted": accepted,
        "head": head.as_ref().map(encode_order_key),
    })))
}

async fn stream_doc(
    State(state): State<AppSyncState>,
    Path((namespace, doc_id)): Path<(String, String)>,
    Query(query): Query<StreamQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, AppSyncError> {
    let store_id = validate_route_ids(&namespace, &doc_id)?;
    let mut cursor = parse_after_cursor(query.after.as_deref())?;
    let mut watch = state.backend.head_watch();
    let mut presence_rx = state.presence.subscribe(&namespace, &doc_id);
    let backend = Arc::clone(&state.backend);

    let (tx, rx) = mpsc::channel::<Event>(128);
    tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(SSE_HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so heartbeats fire every 20s.
        heartbeat.tick().await;

        loop {
            watch.mark_seen();
            let backend_read = Arc::clone(&backend);
            let store_read = store_id.clone();
            let doc_read = doc_id.clone();
            let after = cursor;
            let batch = tokio::task::spawn_blocking(move || {
                backend_read.doc_ops_since(&store_read, &doc_read, after, DEFAULT_PULL_OPS_LIMIT)
            })
            .await;

            match batch {
                Ok(Ok(rows)) if !rows.is_empty() => {
                    for (key, op, envelope) in &rows {
                        if let Ok(wire) = to_wire_op(key, op, envelope)
                            && let Ok(data) = serde_json::to_string(&wire)
                        {
                            if tx.send(Event::default().event("op").data(data)).await.is_err() {
                                return;
                            }
                            cursor = Some(*key);
                        }
                    }
                    continue;
                }
                Ok(Ok(_)) => {}
                _ => return,
            }

            tokio::select! {
                ticked = watch.wait_tick() => {
                    if !ticked {
                        return;
                    }
                }
                pres = presence_rx.recv() => {
                    match pres {
                        Ok(ev) => {
                            if let Ok(data) = serde_json::to_string(&ev)
                                && tx.send(Event::default().event("presence").data(data)).await.is_err()
                            {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
                _ = heartbeat.tick() => {
                    let hb = serde_json::json!({ "ts_ms": unix_ms_now() }).to_string();
                    if tx.send(Event::default().event("heartbeat").data(hb)).await.is_err() {
                        return;
                    }
                }
                _ = tx.closed() => return,
            }
        }
    });

    let event_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|event| (Ok::<Event, Infallible>(event), rx))
    });

    Ok(Sse::new(event_stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
struct PostPresenceBody {
    actor: String,
    state: serde_json::Value,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

async fn post_presence(
    State(state): State<AppSyncState>,
    Path((namespace, doc_id)): Path<(String, String)>,
    Json(body): Json<PostPresenceBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppSyncError> {
    let _store_id = validate_route_ids(&namespace, &doc_id)?;
    let actor = body.actor.trim().to_string();
    if actor.is_empty() || actor.len() > 256 {
        return Err(AppSyncError::BadRequest(
            "actor must be non-empty and <= 256 bytes".to_string(),
        ));
    }
    let serialized_len = serde_json::to_vec(&body.state)
        .map(|v| v.len())
        .unwrap_or(MAX_PRESENCE_BYTES + 1);
    if serialized_len > MAX_PRESENCE_BYTES {
        return Err(AppSyncError::PayloadTooLarge(format!(
            "presence payload exceeds {MAX_PRESENCE_BYTES} bytes"
        )));
    }
    let event = PresenceEvent {
        namespace,
        doc_id,
        actor,
        state: body.state,
        ttl_ms: body.ttl_ms,
        ts_ms: unix_ms_now(),
    };
    let subscribers = state.presence.publish(event);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "ok": true,
            "subscribers": subscribers,
        })),
    ))
}

async fn get_snapshot(
    State(state): State<AppSyncState>,
    Path((namespace, doc_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppSyncError> {
    let store_id = validate_route_ids(&namespace, &doc_id)?;
    let backend = Arc::clone(&state.backend);
    let store_read = store_id.clone();
    let doc_read = doc_id.clone();
    let (checkpoint, tail) = tokio::task::spawn_blocking(move || {
        let checkpoint = backend.latest_checkpoint(&store_read, &doc_read)?;
        let tail = backend.doc_head(&store_read, &doc_read)?;
        Ok::<_, AppSyncError>((checkpoint, tail))
    })
    .await
    .map_err(|e| AppSyncError::Internal(format!("get_snapshot join: {e}")))??;

    let checkpoint_wire = match checkpoint {
        Some((key, op, envelope)) => Some(to_wire_op(&key, &op, &envelope)?),
        None => None,
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "namespace": namespace,
        "doc_id": doc_id,
        "checkpoint": checkpoint_wire,
        "tail_cursor": tail.as_ref().map(encode_order_key),
    })))
}

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
