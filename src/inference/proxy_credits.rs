//! Address-bound paid inference. The desktop signs requests; only the service
//! resolves Stripe customers and holds the gateway credential.
#![allow(unused_imports)]
use crate::mesh_sync::host::{MeshDbHost as _, MeshPoolHost, ProxyBillingIdentity};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use super::cloud::{chat_completions, generate_content, messages, openai_compatible, responses};
use super::remote_orchard::{RemoteOrchardContext, canonical_payload};
use super::{ApiFormat, InferenceError, InferenceRequest, InferenceStream, ModelId};

pub const MODEL_PREFIX: &str = "proxy-credits:";
const ORIGIN: &str = "https://api.theproxycompany.com";
const PATH: &str = "/v1/chat/completions";
const COMPACT_PATH: &str = "/v1/responses/compact";

#[path = "paid_attempt_sink.rs"]
mod paid_attempt_sink;
pub use paid_attempt_sink::PaidAttemptSink;

#[path = "proxy_credits_models.rs"]
mod models;
pub use models::{
    bypasses_proxy_credits_first, can_route_via_proxy_credits_flag, is_local_auth_provider,
    paid_api_format, paid_model, qualified_model, strip_openrouter_tier_suffix,
    with_registry_openrouter_selection, with_registry_selection,
};

pub struct ProxyCreditsSigner {
    identity: crate::device_identity::DeviceIdentityHandle,
    origin: String,
    resolve: std::sync::Arc<dyn Fn() -> Result<ProxyBillingIdentity, InferenceError> + Send + Sync>,
    last_request_id: std::sync::Mutex<Option<String>>,
    sink: PaidAttemptSink,
}

impl ProxyCreditsSigner {
    fn new(context: &RemoteOrchardContext<impl MeshPoolHost>, origin: &str) -> Self {
        Self::new_with_sink(context, origin, PaidAttemptSink::default())
    }

    fn new_with_sink(
        context: &RemoteOrchardContext<impl MeshPoolHost>,
        origin: &str,
        sink: PaidAttemptSink,
    ) -> Self {
        let pool = context.pool.clone();
        let key = hex::encode(context.identity.public_key_sec1());
        Self {
            identity: context.identity.clone(),
            origin: origin.to_owned(),
            resolve: std::sync::Arc::new(move || billing_identity(pool.as_ref(), &key)),
            last_request_id: Default::default(),
            sink,
        }
    }

    async fn billing_identity(&self) -> Result<ProxyBillingIdentity, InferenceError> {
        let resolve = self.resolve.clone();
        tokio::task::spawn_blocking(move || resolve())
            .await
            .map_err(|e| InferenceError::Internal(e.to_string()))?
    }

    pub async fn post_json(
        &self,
        http: &Client,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
    ) -> Result<reqwest::Response, InferenceError> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let body = serde_json::to_vec(payload)?;
        let billing = self.billing_identity().await?;
        self.sink.record(&request_id, &billing.username);
        *self
            .last_request_id
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(request_id.clone());
        send_signed_response(
            http,
            self,
            reqwest::Method::POST,
            path_and_query,
            Some("application/json"),
            extra_headers,
            &request_id,
            body,
        )
        .await
    }
}

fn chat_completions_request_body(request: &InferenceRequest) -> Result<Value, InferenceError> {
    if request.n.is_some_and(|count| count != 1) {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    let mut body = chat_completions::merged_paid_request_body(request)?;
    let fields = serde_json::to_value(request)?;
    for key in [
        "top_k",
        "min_p",
        "repetition_penalty",
        "repetition_context_size",
        "best_of",
        "final_candidates",
    ] {
        if let Some(value) = fields.get(key) {
            body[key] = value.clone();
        }
    }
    if let Some(effort) = request.reasoning_effort.as_deref() {
        body["reasoning_effort"] = json!(effort);
    } else if let Some(reasoning) = request.reasoning {
        body["reasoning_effort"] = json!(if reasoning { "medium" } else { "none" });
    }
    if let Some(parallel) = request.parallel_tool_calls {
        body["parallel_tool_calls"] = json!(parallel);
    }
    let model = qualified_model(&request.model)?;
    body["model"] = json!(model);
    body["stream"] = json!(true);
    body["stream_options"] = json!({"include_usage": true});
    if body.get("extra_body").is_some() {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits require provider options at the top level; nested extra_body is unsupported".into(),
        ));
    }
    if let Some(count) = body.as_object_mut().unwrap().remove("n")
        && count.as_u64() != Some(1)
    {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    Ok(body)
}

pub fn has_billing_identity(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> bool {
    billing_identity(
        context.pool.as_ref(),
        &hex::encode(context.identity.public_key_sec1()),
    )
    .is_ok()
}

pub async fn compact(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    compact_with_sink(
        context,
        http,
        model,
        input,
        instructions,
        &PaidAttemptSink::default(),
    )
    .await
}

pub async fn compact_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    sink: &PaidAttemptSink,
) -> Result<responses::CompactedWindow, InferenceError> {
    compact_at_origin_with_sink(context, http, model, input, instructions, ORIGIN, sink).await
}

pub async fn compact_at_origin_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    origin: &str,
    sink: &PaidAttemptSink,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    compact_signed(
        http,
        &ProxyCreditsSigner::new(context, origin),
        model,
        input,
        instructions,
        sink,
    )
    .await
}

pub async fn stream(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    stream_with_sink(context, http, request, &PaidAttemptSink::default()).await
}

pub async fn stream_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request: InferenceRequest,
    sink: &PaidAttemptSink,
) -> Result<InferenceStream, InferenceError> {
    stream_at_origin_with_sink(context, http, request, ORIGIN, sink).await
}

pub async fn stream_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request: InferenceRequest,
    origin: &str,
) -> Result<InferenceStream, InferenceError> {
    stream_at_origin_with_sink(context, http, request, origin, &PaidAttemptSink::default()).await
}

pub async fn stream_at_origin_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    mut request: InferenceRequest,
    origin: &str,
    sink: &PaidAttemptSink,
) -> Result<InferenceStream, InferenceError> {
    if request.n.is_some_and(|count| count != 1) {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    let qualified = qualified_model(&request.model)?;
    let native_format = paid_api_format(&qualified);
    request.model.name = qualified;
    request.model.api_format = native_format;

    let signer = ProxyCreditsSigner::new_with_sink(context, origin, sink.clone());

    let stream = match native_format {
        ApiFormat::Messages => messages::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::GenerateContent => {
            generate_content::stream_proxy_credits(http, &signer, request).await
        }
        ApiFormat::Responses => responses::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::ChatCompletions => {
            let body = chat_completions_request_body(&request)?;
            let model = body["model"].as_str().unwrap_or_default().to_string();
            let response = signer.post_json(http, PATH, &[], &body).await?;
            let status = response.status();
            if !status.is_success() {
                let error_text = response.text().await.unwrap_or_default();
                return Err(openai_compatible::error_from_body(
                    status,
                    error_text,
                    "proxy-credits",
                ));
            }
            Ok(chat_completions::stream_response(response, model).await)
        }
    }?;
    let last_request_id = signer
        .last_request_id
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    if let Some(id) = last_request_id {
        let username = signer.billing_identity().await?.username;
        stream
            .metadata_handle()
            .set_billing_request(id, username.to_ascii_lowercase());
    }
    Ok(stream)
}

fn billing_identity(
    pool: &impl MeshPoolHost,
    key: &str,
) -> Result<ProxyBillingIdentity, InferenceError> {
    let invalid = |e: crate::sqlite::SqliteError| InferenceError::InvalidRequest(e.to_string());
    let db = pool.get().map_err(invalid)?;
    let mut selected = match db.stored_proxy_billing_identity().map_err(invalid)? {
        Some(None) => return Err(setup_required()),
        Some(Some(identity)) => {
            // A trial enrollment can belong to a different address than the roster.
            if !db
                .tunnel_username()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case(identity.username.trim()))
            {
                return Ok(identity);
            }
            identity
        }
        None => ProxyBillingIdentity {
            username: db
                .tunnel_username()
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            registry_device_id: String::new(),
        },
    };
    drop(db);
    if selected.username.trim().is_empty() {
        return Err(setup_required());
    }
    if let Some(mesh) = pool.mesh_context() {
        let candidates = mesh
            .candidates
            .lock()
            .map_err(|_| InferenceError::Internal("mesh candidate lock poisoned".into()))?;
        if let Some(peer) = candidates
            .iter()
            .filter(|peer| {
                !peer.device_id.trim().is_empty()
                    && peer
                        .mesh_public_key_hex
                        .as_deref()
                        .is_some_and(|k| k.eq_ignore_ascii_case(key))
            })
            .min_by_key(|peer| !peer.is_self)
        {
            selected.registry_device_id = peer.device_id.trim().to_string();
        }
    }
    if selected.registry_device_id.trim().is_empty() {
        return Err(setup_required());
    }
    Ok(selected)
}

async fn resolve_billing_identity(
    context: &RemoteOrchardContext<impl MeshPoolHost>,
) -> Result<ProxyBillingIdentity, InferenceError> {
    ProxyCreditsSigner::new(context, ORIGIN)
        .billing_identity()
        .await
}

fn setup_required() -> InferenceError {
    InferenceError::InvalidRequest("Proxy Credits require address-linked billing setup".to_string())
}

#[path = "proxy_credits_http.rs"]
pub mod http_transport;
use http_transport::{compact_signed, send_signed_response};
pub use http_transport::{
    post_raw_responses, post_raw_responses_at_origin, post_raw_responses_at_origin_with_sink,
    request_raw, request_raw_at_origin,
};

#[path = "proxy_credits_live.rs"]
pub mod live;
#[cfg(test)]
use live::LIVE_SESSIONS_PATH;
pub use live::{
    is_proxy_credits_live_endpoint, live_session_websocket_request,
    live_session_websocket_request_at_origin, live_session_websocket_request_for_endpoint,
};

pub async fn post_raw_responses_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request_id: &str,
    body: Vec<u8>,
    sink: &PaidAttemptSink,
) -> Result<(reqwest::Response, String), InferenceError> {
    post_raw_responses_at_origin_with_sink(context, http, ORIGIN, request_id, body, sink).await
}
