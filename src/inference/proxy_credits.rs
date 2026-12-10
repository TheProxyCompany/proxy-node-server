//! Address-bound paid inference. The desktop signs requests; only the service
//! resolves Stripe customers and holds the gateway credential.
#![allow(unused_imports)]
use crate::mesh_sync::host::{MeshDbHost as _, MeshPoolHost as _};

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

#[path = "proxy_credits_models.rs"]
mod models;
pub use models::{
    bypasses_proxy_credits_first, can_route_via_proxy_credits_flag, is_excluded_from_proxy_credits,
    is_local_auth_provider, paid_api_format, paid_model, qualified_model,
    strip_openrouter_tier_suffix, with_registry_openrouter_selection, with_registry_selection,
};

pub struct ProxyCreditsSigner {
    identity: crate::device_identity::DeviceIdentityHandle,
    origin: String,
    username: String,
    device_id: String,
}

impl ProxyCreditsSigner {
    pub async fn post_json(
        &self,
        http: &Client,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
    ) -> Result<(String, reqwest::Response), InferenceError> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let body = serde_json::to_vec(payload)?;
        let resp = send_signed_response(
            http,
            &self.identity,
            &self.origin,
            reqwest::Method::POST,
            path_and_query,
            Some("application/json"),
            extra_headers,
            &self.username,
            &self.device_id,
            &request_id,
            body,
        )
        .await?;
        Ok((request_id, resp))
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
    let Ok(db) = context.pool.get() else {
        return false;
    };
    let legacy_username = match db.stored_proxy_billing_identity() {
        Ok(Some(Some(_))) => return true,
        Ok(Some(None)) | Err(_) => return false,
        Ok(None) => db.tunnel_username(),
    };
    drop(db);
    if !legacy_username.is_some_and(|name| !name.trim().is_empty()) {
        return false;
    }
    mesh_registry_device_id(context).ok().flatten().is_some()
}

pub async fn compact(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    compact_at_origin(context, http, model, input, instructions, ORIGIN).await
}

async fn compact_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    origin: &str,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    let identity = resolve_billing_identity(context).await?;
    compact_signed(
        http,
        &context.identity,
        origin,
        &identity.username,
        &identity.registry_device_id,
        model,
        input,
        instructions,
    )
    .await
}

pub async fn stream(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    stream_at_origin(context, http, request, ORIGIN).await
}

pub async fn stream_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    mut request: InferenceRequest,
    origin: &str,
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

    let identity = resolve_billing_identity(context).await?;
    let signer = ProxyCreditsSigner {
        identity: context.identity.clone(),
        origin: origin.to_string(),
        username: identity.username,
        device_id: identity.registry_device_id,
    };

    match native_format {
        ApiFormat::Messages => messages::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::GenerateContent => {
            generate_content::stream_proxy_credits(http, &signer, request).await
        }
        ApiFormat::Responses => responses::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::ChatCompletions => {
            let body = chat_completions_request_body(&request)?;
            let model = body["model"].as_str().unwrap_or_default().to_string();
            let (request_id, response) = signer.post_json(http, PATH, &[], &body).await?;
            let status = response.status();
            if !status.is_success() {
                let error_text = response.text().await.unwrap_or_default();
                return Err(openai_compatible::error_from_body(
                    status,
                    error_text,
                    "proxy-credits",
                ));
            }
            let guard = super::cloud::ProxyCreditsStreamGuard::arm(
                request.seat_participant.as_deref(),
                &request_id,
            );
            Ok(chat_completions::stream_response_with_guard(response, model, Some(guard)).await)
        }
    }
}

fn mesh_registry_device_id(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> Result<Option<String>, InferenceError> {
    let Some(mesh) = context.pool.mesh_context() else {
        return Ok(None);
    };
    let our_key = hex::encode(context.identity.public_key_sec1());
    let candidates = mesh
        .candidates
        .lock()
        .map_err(|_| InferenceError::Internal("mesh candidate lock poisoned".into()))?;
    Ok(candidates
        .iter()
        .find(|candidate| {
            candidate
                .mesh_public_key_hex
                .as_deref()
                .is_some_and(|key| key.eq_ignore_ascii_case(&our_key))
                && !candidate.device_id.trim().is_empty()
        })
        .map(|candidate| candidate.device_id.clone()))
}

async fn resolve_billing_identity(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> Result<crate::mesh_sync::host::ProxyBillingIdentity, InferenceError> {
    let pool = context.pool.clone();
    let (selected, legacy_username) = tokio::task::spawn_blocking(move || {
        let db = pool.get()?;
        let selected = db.stored_proxy_billing_identity()?;
        // A cleared/changed explicit selection must never consult the old tunnel.
        let username = if selected.is_none() {
            Ok::<_, crate::sqlite::SqliteError>(db.tunnel_username())?
        } else {
            None
        };
        Ok::<_, crate::sqlite::SqliteError>((selected, username))
    })
    .await
    .map_err(|error| InferenceError::Internal(error.to_string()))?
    .map_err(|error| InferenceError::InvalidRequest(error.to_string()))?;
    if let Some(selected) = selected {
        return selected.ok_or_else(setup_required);
    }
    let username = legacy_username
        .map(|name| name.trim().to_lowercase())
        .filter(|name| !name.is_empty())
        .ok_or_else(setup_required)?;
    let registry_device_id = mesh_registry_device_id(context)?.ok_or_else(setup_required)?;
    Ok(crate::mesh_sync::host::ProxyBillingIdentity {
        username,
        registry_device_id,
    })
}

fn setup_required() -> InferenceError {
    InferenceError::InvalidRequest("Proxy Credits require address-linked billing setup".to_string())
}

#[path = "proxy_credits_http.rs"]
pub mod http_transport;
#[cfg(test)]
use http_transport::stream_signed;
use http_transport::{compact_signed, send_signed_response};
pub use http_transport::{request_raw, request_raw_at_origin};

#[path = "proxy_credits_live.rs"]
pub mod live;
#[cfg(test)]
use live::LIVE_SESSIONS_PATH;
pub use live::{
    is_proxy_credits_live_endpoint, live_session_websocket_request,
    live_session_websocket_request_at_origin, live_session_websocket_request_for_endpoint,
};

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SettledCreditReceipt {
    pub request_id: String,
    pub status: String,
    pub settled: bool,
    pub billed_cost_usd: Option<f64>,
    pub model_id: String,
    pub settled_at: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct SettledCreditReceiptsEnvelope {
    receipts: Vec<SettledCreditReceipt>,
}

pub async fn fetch_settled_receipts(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request_ids: &[String],
) -> Result<Vec<SettledCreditReceipt>, InferenceError> {
    fetch_settled_receipts_at_origin(context, http, ORIGIN, request_ids).await
}

pub async fn fetch_settled_receipts_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    origin: &str,
    request_ids: &[String],
) -> Result<Vec<SettledCreditReceipt>, InferenceError> {
    if request_ids.is_empty() {
        return Ok(Vec::new());
    }
    let identity = resolve_billing_identity(context).await?;
    let lookup_id = uuid::Uuid::new_v4().to_string();
    let payload = json!({
        "username": identity.username,
        "request_ids": request_ids,
    });
    let response = http_transport::post_signed_for_receipts(
        http,
        &context.identity,
        origin,
        "/v1/proxy-ing/billing/receipts",
        &identity.username,
        &identity.registry_device_id,
        &lookup_id,
        payload,
    )
    .await?;
    let parsed: SettledCreditReceiptsEnvelope = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse billing receipts response: {e}"))
    })?;
    Ok(parsed.receipts)
}

pub async fn post_raw_responses_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    origin: &str,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    http_transport::post_raw_responses_at_origin(context, http, origin, request_id, body).await
}

pub async fn post_raw_responses(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    http_transport::post_raw_responses_at_origin(context, http, ORIGIN, request_id, body).await
}
