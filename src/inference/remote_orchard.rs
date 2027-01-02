//! Remote orchard dispatch: run a loadout-pinned local model on a sibling
//! mesh device through the proxy.ing wildcard router.
//!
//! A request whose `ModelId.target_device` names a non-local mesh device is
//! POSTed to `https://<username>.proxy.ing/devices/<device_id>/inference/v1/responses`
//! with the signed device headers the wildcard router verifies
//! (`x-proxy-device-id` / `x-proxy-device-timestamp` / `x-proxy-device-signature`,
//! ECDSA P-256/SHA-256 over the canonical payload from `_shared/device-auth.ts`,
//! raw `r||s` base64url). The target device's Grand Central serves its existing
//! `/inference/v1/responses` SSE surface, and the stream relays back through
//! the same `ResponseEvent` parser the cloud Responses adapter uses.
//!
//! The router addresses devices by their proxy.ing registry id (`dev_...`),
//! while loadouts pin mesh device ids (sha256 of the SEC1 mesh key). The
//! account device feed ([`crate::mesh::CandidatePeer`]) carries both, so the
//! mesh hex resolves to a registry id by deriving each candidate's mesh id
//! from its advertised key. An unresolvable or offline target is a clean
//! error naming the device - never a silent local fallback.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Client;
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::device_identity::DeviceIdentityHandle;
use crate::inference::cloud::responses::{input_items, parse_sse_event};
use crate::inference::cloud::spawn_sse_parser;
use crate::inference::stream::InferenceStreamMetadataHandle;
use crate::inference::{InferenceError, InferenceRequest, InferenceStream, ToolChoice};
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};

/// Must match `DEVICE_REQUEST_PAYLOAD_VERSION_V2` in
/// `proxy-web-services/cloudflare/workers/_shared/device-auth.ts`. Targeted
/// /inference dispatch requires the v2 body-binding payload; the router
/// pre-filters it and the target's Grand Central re-verifies it end-to-end.
pub use crate::inference_gateway::{
    HEADER_DEVICE_AUTH_VERSION, HEADER_DEVICE_BODY_SHA256, HEADER_DEVICE_ID,
    HEADER_DEVICE_SIGNATURE, HEADER_DEVICE_TIMESTAMP, device_inference_path,
};
pub use crate::net::gate::canonical_payload;

/// What the remote path needs from the host process: the mesh signing
/// identity, the pool (proxy.ing username + mesh candidate feed), and the
/// account MCP bearer token the target's tunnel middleware expects.
pub struct RemoteOrchardContext<P: MeshPoolHost> {
    pub identity: DeviceIdentityHandle,
    pub pool: Arc<P>,
    bearer_token: Arc<tokio::sync::RwLock<Option<String>>>,
}

impl<P: MeshPoolHost> RemoteOrchardContext<P> {
    pub fn new(
        identity: DeviceIdentityHandle,
        pool: Arc<P>,
        bearer_token: Arc<tokio::sync::RwLock<Option<String>>>,
    ) -> Self {
        Self {
            identity,
            pool,
            bearer_token,
        }
    }

    pub async fn bearer_token(&self) -> Option<String> {
        self.bearer_token.read().await.clone()
    }
}

/// Stream `request` on the mesh device named by `request.model.target_device`.
pub async fn stream<P: MeshPoolHost>(
    context: &RemoteOrchardContext<P>,
    http: &Client,
    request: &InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    crate::inference::reject_native_responses_items(&request.messages, "Orchard")
        .map_err(InferenceError::InvalidRequest)?;
    let target_hex =
        request.model.target_device.as_deref().ok_or_else(|| {
            InferenceError::Internal("remote dispatch without target device".into())
        })?;
    let route = resolve_route(context, target_hex).await?;
    let bearer_token = context.bearer_token().await;
    stream_to_device(
        http,
        &context.identity,
        bearer_token.as_deref(),
        &format!(
            "https://{}.{}",
            route.username,
            crate::network_env::ProxyNetworkEnv::current().address_domain()
        ),
        &route.username,
        &route.local_registry_id,
        &route.target_registry_id,
        &route.device_name,
        request,
    )
    .await
}

struct RemoteRoute {
    username: String,
    /// This device's proxy.ing registry id (`dev_...`), sent as `x-proxy-device-id`.
    local_registry_id: String,
    /// The target's proxy.ing registry id, addressed in the URL path.
    target_registry_id: String,
    /// Human name for error messages: the registry label, else a hex prefix.
    device_name: String,
}

async fn resolve_route<P: MeshPoolHost>(
    context: &RemoteOrchardContext<P>,
    target_hex: &str,
) -> Result<RemoteRoute, InferenceError> {
    let device_name = short_hex(target_hex);

    let pool = Arc::clone(&context.pool);
    let username = tokio::task::spawn_blocking(
        move || -> Result<Option<String>, crate::sqlite::SqliteError> {
            let db = pool.get()?;
            Ok(db.tunnel_username())
        },
    )
    .await
    .map_err(|error| InferenceError::Internal(format!("tunnel config task: {error}")))?
    .map_err(|error| InferenceError::Internal(format!("tunnel config: {error}")))?
    .filter(|username| !username.trim().is_empty())
    .ok_or_else(|| {
        InferenceError::BackendUnavailable(format!(
            "Device {device_name} is unreachable: this device has no proxy.ing account paired"
        ))
    })?;

    let mesh = context.pool.mesh_context().ok_or_else(|| {
        InferenceError::BackendUnavailable(format!(
            "Device {device_name} is unreachable: the device mesh is not running"
        ))
    })?;
    let candidates = mesh
        .candidates
        .lock()
        .map_err(|_| InferenceError::Internal("mesh candidate lock poisoned".into()))?
        .clone();

    let our_key_hex = hex::encode(context.identity.public_key_sec1());
    let mut local_registry_id = None;
    let mut target_registry_id = None;
    let mut target_label = None;
    for candidate in &candidates {
        let Some(key_hex) = candidate.mesh_public_key_hex.as_deref() else {
            continue;
        };
        if key_hex.eq_ignore_ascii_case(&our_key_hex) {
            local_registry_id = Some(candidate.device_id.clone());
        } else if crate::mesh_sync::candidate_device_id(key_hex)
            .is_some_and(|id| id.to_hex().eq_ignore_ascii_case(target_hex))
        {
            target_registry_id = Some(candidate.device_id.clone());
            target_label = candidate.label.clone();
        }
    }

    let device_name = target_label.unwrap_or(device_name);
    let target_registry_id = target_registry_id.ok_or_else(|| {
        InferenceError::BackendUnavailable(format!(
            "Device {device_name} is unreachable: it is not in the proxy.ing device network"
        ))
    })?;
    let local_registry_id = local_registry_id.ok_or_else(|| {
        InferenceError::BackendUnavailable(format!(
            "Device {device_name} is unreachable: this device is not enrolled in the proxy.ing device network"
        ))
    })?;

    Ok(RemoteRoute {
        username: username.trim().to_lowercase(),
        local_registry_id,
        target_registry_id,
        device_name,
    })
}

fn short_hex(hex: &str) -> String {
    hex.get(..8).unwrap_or(hex).to_string()
}

/// The exact v2 string `_shared/device-auth.ts` `buildDeviceRequestPayload`
/// reconstructs and verifies. `body_sha256` is the unpadded base64url SHA-256
/// of the exact request body bytes, binding the payload into the signature.
/// Shared with [`crate::mcp::server`]'s tunnel auth, which re-verifies inbound
/// dispatch against the same string.
fn unix_timestamp_seconds() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
        .to_string()
}

/// Origin-side convergence for pending models: a target answering 202 is
/// still downloading or loading the model, and a cold load takes minutes -
/// far longer than any caller's retry budget. The dispatch itself waits it
/// out, re-issuing the POST until the deadline passes.
const PENDING_MODEL_DEADLINE: Duration = Duration::from_secs(180);
const PENDING_MODEL_POLL_INTERVAL: Duration = Duration::from_secs(3);
const PENDING_MODEL_LOG_INTERVAL: Duration = Duration::from_secs(15);

enum DeviceAttempt {
    Stream(InferenceStream),
    /// The 202 pending-model body (`inference::http::pending_model_response`).
    Pending(String),
}

#[allow(clippy::too_many_arguments)]
async fn stream_to_device(
    http: &Client,
    identity: &DeviceIdentityHandle,
    bearer_token: Option<&str>,
    base_url: &str,
    username: &str,
    local_registry_id: &str,
    target_registry_id: &str,
    device_name: &str,
    request: &InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    stream_to_device_with_retry(
        http,
        identity,
        bearer_token,
        base_url,
        username,
        local_registry_id,
        target_registry_id,
        device_name,
        request,
        PENDING_MODEL_DEADLINE,
        PENDING_MODEL_POLL_INTERVAL,
    )
    .await
}

/// Loop the signed POST while the target answers 202. Each attempt goes back
/// through [`attempt_stream_to_device`], which rebuilds the timestamp and
/// signature - the wildcard router rejects stale ones. If the model is still
/// pending when the next poll would pass the deadline, surface the latest
/// status and progress as the retryable pending-model error.
#[allow(clippy::too_many_arguments)]
async fn stream_to_device_with_retry(
    http: &Client,
    identity: &DeviceIdentityHandle,
    bearer_token: Option<&str>,
    base_url: &str,
    username: &str,
    local_registry_id: &str,
    target_registry_id: &str,
    device_name: &str,
    request: &InferenceRequest,
    deadline: Duration,
    poll_interval: Duration,
) -> Result<InferenceStream, InferenceError> {
    let give_up = tokio::time::Instant::now() + deadline;
    let mut last_log: Option<tokio::time::Instant> = None;
    loop {
        let attempt = attempt_stream_to_device(
            http,
            identity,
            bearer_token,
            base_url,
            username,
            local_registry_id,
            target_registry_id,
            device_name,
            request,
        )
        .await?;
        let pending_body = match attempt {
            DeviceAttempt::Stream(stream) => return Ok(stream),
            DeviceAttempt::Pending(body) => body,
        };
        let message = pending_model_message(device_name, &request.model.name, &pending_body);
        let now = tokio::time::Instant::now();
        if now + poll_interval > give_up {
            return Err(InferenceError::BackendUnavailable(message));
        }
        if last_log.is_none_or(|logged| now - logged >= PENDING_MODEL_LOG_INTERVAL) {
            tracing::info!("{message}; polling until it serves");
            last_log = Some(now);
        }
        tokio::time::sleep(poll_interval).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn attempt_stream_to_device(
    http: &Client,
    identity: &DeviceIdentityHandle,
    bearer_token: Option<&str>,
    base_url: &str,
    username: &str,
    local_registry_id: &str,
    target_registry_id: &str,
    device_name: &str,
    request: &InferenceRequest,
) -> Result<DeviceAttempt, InferenceError> {
    let env = crate::network_env::ProxyNetworkEnv::current();
    env.validate_outbound_url(base_url)
        .map_err(InferenceError::InvalidRequest)?;
    let path = device_inference_path(target_registry_id);
    let url = format!("{}{path}", base_url.trim_end_matches('/'));
    let timestamp = unix_timestamp_seconds();
    let body = serde_json::to_vec(&build_request_body(request))
        .map_err(|error| InferenceError::Internal(format!("request body: {error}")))?;
    let body_sha256 = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&body));
    let payload = canonical_payload(username, "POST", &path, &timestamp, &body_sha256);
    let signature = URL_SAFE_NO_PAD.encode(identity.sign(payload.as_bytes()));

    tracing::debug!(
        model = %request.model.name,
        device = %device_name,
        url = %url,
        "sending remote orchard inference request"
    );

    let mut builder = http
        .post(&url)
        .header("content-type", "application/json")
        .header(HEADER_DEVICE_ID, local_registry_id)
        .header(HEADER_DEVICE_TIMESTAMP, &timestamp)
        .header(HEADER_DEVICE_AUTH_VERSION, "2")
        .header(HEADER_DEVICE_BODY_SHA256, &body_sha256)
        .header(HEADER_DEVICE_SIGNATURE, &signature);
    builder = env.apply_staging_access_headers(builder);
    if let Some(token) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = builder.body(body).send().await.map_err(|error| {
        InferenceError::BackendUnavailable(format!("Device {device_name} is unreachable: {error}"))
    })?;

    let status = response.status();
    if status == reqwest::StatusCode::ACCEPTED {
        let body = response.text().await.unwrap_or_default();
        return Ok(DeviceAttempt::Pending(body));
    }
    if !status.is_success() {
        let mut detail = response.text().await.unwrap_or_default();
        detail.truncate(300);
        let detail = detail.trim();
        return Err(InferenceError::BackendUnavailable(if detail.is_empty() {
            format!("Device {device_name} rejected the inference request ({status})")
        } else {
            format!("Device {device_name} rejected the inference request ({status}): {detail}")
        }));
    }

    let mut sequence_number = 0u64;
    let metadata = InferenceStreamMetadataHandle::default();
    let parser_metadata = metadata.clone();
    let mut events_rx = spawn_sse_parser(response, move |event_type, data| {
        parse_sse_event(event_type, data, &mut sequence_number, &parser_metadata)
    })
    .await;

    // Interruptible relay: cancel() aborts the relay task, which drops the
    // parser's receiver, which makes the parser task return and drop the
    // HTTP response - closing the tunnel connection so the target device's
    // disconnect guard cancels the actual generation. Without this, a party
    // interrupt would no-op and drain the remote generation to completion.
    let (relay_tx, relay_rx) = tokio::sync::mpsc::unbounded_channel();
    let relay = tokio::spawn(async move {
        loop {
            // Select on consumer departure too: a dropped stream must close
            // the connection even while the device is silent (prefill).
            let event = tokio::select! {
                biased;
                _ = relay_tx.closed() => return,
                event = events_rx.recv() => match event {
                    Some(event) => event,
                    None => return,
                },
            };
            if relay_tx.send(event).is_err() {
                return;
            }
        }
    });
    let abort = relay.abort_handle();
    let cancel: crate::inference::stream::CancelFn = Arc::new(move || {
        let abort = abort.clone();
        Box::pin(async move {
            abort.abort();
            Ok(())
        })
    });
    Ok(DeviceAttempt::Stream(
        InferenceStream::from_channel_with_metadata(relay_rx, metadata).with_cancel(cancel),
    ))
}

/// Human-readable pending-model line from the 202 body: device, model, and
/// load status - with percent progress when the body carries it. Used for
/// the poll-cycle log and, at the deadline, the retryable error message.
fn pending_model_message(device_name: &str, model: &str, body: &str) -> String {
    let payload: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let status = payload
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("loading");
    let percent = payload.get("progress").and_then(|progress| {
        let downloaded = progress.get("bytes_downloaded")?.as_u64()?;
        let total = progress.get("bytes_total")?.as_u64()?;
        (total > 0).then(|| downloaded.saturating_mul(100) / total)
    });
    match percent {
        Some(percent) => format!("Device {device_name} is {status} model {model} ({percent}%)"),
        None => format!("Device {device_name} is {status} model {model}"),
    }
}

/// Serialize the request exactly as the target's `/inference/v1/responses`
/// surface (`inference::http::responses::ResponsesRequestBody`) parses it.
fn build_request_body(request: &InferenceRequest) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("model".to_string(), json!(request.model.name));
    body.insert(
        "input".to_string(),
        Value::Array(input_items(&request.messages)),
    );
    body.insert("stream".to_string(), Value::Bool(true));
    if let Some(system) = request.system.as_ref() {
        body.insert("instructions".to_string(), json!(system));
    }
    if let Some(max_tokens) = request.max_tokens {
        body.insert("max_output_tokens".to_string(), json!(max_tokens));
    }
    if let Some(temperature) = request.temperature {
        body.insert("temperature".to_string(), json!(temperature));
    }
    if let Some(top_p) = request.top_p {
        body.insert("top_p".to_string(), json!(top_p));
    }
    if let Some(top_k) = request.top_k {
        body.insert("top_k".to_string(), json!(top_k));
    }
    if let Some(min_p) = request.min_p {
        body.insert("min_p".to_string(), json!(min_p));
    }
    if let Some(frequency_penalty) = request.frequency_penalty {
        body.insert("frequency_penalty".to_string(), json!(frequency_penalty));
    }
    if let Some(presence_penalty) = request.presence_penalty {
        body.insert("presence_penalty".to_string(), json!(presence_penalty));
    }
    if let Some(top_logprobs) = request.top_logprobs {
        body.insert("top_logprobs".to_string(), json!(top_logprobs));
    }
    if let Some(tools) = request.core_tools.as_ref() {
        let tools = tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                })
            })
            .collect::<Vec<_>>();
        body.insert("tools".to_string(), Value::Array(tools));
    }
    if let Some(choice) = request.tool_choice.as_ref() {
        let choice = match choice {
            ToolChoice::Auto => json!("auto"),
            ToolChoice::Required => json!("required"),
            ToolChoice::None => json!("none"),
            ToolChoice::Tool { name } => json!({ "type": "function", "name": name }),
        };
        body.insert("tool_choice".to_string(), choice);
    }
    if let Some(text) = request.response_format.as_ref() {
        body.insert("text".to_string(), text.clone());
    }
    match (request.reasoning_effort.as_ref(), request.reasoning) {
        (Some(effort), _) => {
            body.insert("reasoning".to_string(), json!({ "effort": effort }));
        }
        (None, Some(enabled)) => {
            body.insert("reasoning".to_string(), json!(enabled));
        }
        (None, None) => {}
    }
    if let Some(task) = request.task_name.as_ref() {
        body.insert("task".to_string(), json!(task));
    }
    Value::Object(body)
}
