//! Google Gemini API adapter.
//!
//! Uses streamGenerateContent endpoint which returns a stream of
//! GenerateContentResponse objects.
//!
//! Supported params: temperature, top_p, top_k, max_tokens, tools, tool_choice,
//!                   system, stop_sequences
//! Unsupported (silently ignored): min_p, frequency_penalty, presence_penalty,
//!                                  repetition_penalty, logit_bias, seed, n,
//!                                  best_of, response_format, reasoning, etc.

#![allow(unused_imports)]
pub mod build;
pub mod sse;

use crate::inference::cloud::spawn_sse_parser;
use crate::inference::cloud::{
    ProviderChunk, ProviderFinishReason, ProviderUsage, adapt_provider_stream,
};
use crate::inference::{
    ContentBlock, CredentialStore, ImageSource, InferenceError, InferenceRequest, InferenceStream,
    Role, ToolChoice,
};
use reqwest::Client;
use serde_json::Value;
use std::sync::Arc;

#[path = "../generate_content_adaptive.rs"]
mod adaptive;

#[path = "../generate_content_schema.rs"]
mod schema;
pub use schema::sanitize_gemini_schema;

#[path = "../generate_content_signatures.rs"]
mod signatures;
pub use signatures::remember_external_metadata;
use signatures::{
    PROXY_CREDITS_ENDPOINT_KEY, SKIP_THOUGHT_SIGNATURE_VALIDATOR, retry_body_for_400,
};

#[path = "../generate_content_wire.rs"]
pub(crate) mod wire;
pub use wire::GeminiRequest;
use wire::{
    GeminiBlob, GeminiContent, GeminiFileData, GeminiFunctionCall, GeminiFunctionCallingConfig,
    GeminiFunctionDeclaration, GeminiFunctionResponse, GeminiGenerationConfig, GeminiPart,
    GeminiThinkingConfig, GeminiTool, GeminiToolConfig, thought_signature,
};
pub const API_BASE: &str = "https://generativelanguage.googleapis.com/v1beta/models";

pub fn gemini_model_slug(model_name: &str) -> &str {
    let trimmed = model_name.trim();
    let unprefixed = trimmed
        .strip_prefix("proxy-credits:")
        .unwrap_or(trimmed)
        .trim();
    let without_provider = unprefixed
        .strip_prefix("google/")
        .or_else(|| unprefixed.strip_prefix("gemini/"))
        .unwrap_or(unprefixed);
    without_provider
        .strip_prefix("models/")
        .unwrap_or(without_provider)
}

pub fn generate_content_url(base_url: Option<&str>, model_name: &str, api_key: &str) -> String {
    let base = base_url.unwrap_or(API_BASE).trim_end_matches('/');
    let slug = gemini_model_slug(model_name);
    let model_url = if base.ends_with("/models") {
        format!("{}/{}", base, slug)
    } else if base.ends_with("/v1beta") {
        format!("{}/models/{}", base, slug)
    } else {
        format!("{}/v1beta/models/{}", base, slug)
    };
    format!(
        "{}:streamGenerateContent?key={}&alt=sse",
        model_url, api_key
    )
}

pub fn parse_error_message(error_text: &str) -> Option<String> {
    let body = serde_json::from_str::<Value>(error_text).ok()?;
    body.get("error")
        .and_then(|error| error.get("message"))
        .and_then(|value| value.as_str())
        .or_else(|| body.get("message").and_then(|value| value.as_str()))
        .or_else(|| body.get("error").and_then(|value| value.as_str()))
        .map(|value| value.to_string())
}

pub fn has_quota_message(message: &str) -> bool {
    message.to_ascii_lowercase().contains("quota")
}

pub fn gemini_http_error(
    status: u16,
    error_text: String,
    credential_provider: &str,
) -> InferenceError {
    if status == 429 {
        let error_message = parse_error_message(&error_text).unwrap_or_else(|| error_text.clone());
        if has_quota_message(&error_message) {
            return InferenceError::InsufficientQuota {
                provider: credential_provider.to_string(),
                message: error_message,
            };
        }
        return InferenceError::RateLimited {
            message: error_message,
        };
    }
    let mut error = InferenceError::api_error_from_body(status, error_text);
    if credential_provider == "proxy-credits"
        && let InferenceError::ApiError {
            error_type,
            code: Some(code),
            ..
        } = &mut error
        && matches!(
            (status, error_type.as_deref()),
            (401, Some("UNAUTHENTICATED")) | (403, Some("PERMISSION_DENIED"))
        )
        && matches!(
            code.as_str(),
            "unknown device"
                | "unknown_device"
                | "ownership_changed"
                | "invalid device signature"
                | "invalid_device_signature"
                | "device request timestamp out of range"
                | "device_request_timestamp_out_of_range"
        )
    {
        *error_type = Some("proxy_billing_error".into());
    }
    error
}

/// List available models from Google Gemini.
/// Returns a list of model IDs.
pub async fn list_models(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    credential_provider: &str,
) -> Result<Vec<String>, InferenceError> {
    let api_key = credentials
        .get(credential_provider)
        .ok_or_else(|| InferenceError::NoCredentials(credential_provider.to_string()))?;

    list_models_at(http, API_BASE, &api_key, credential_provider).await
}

/// The key travels in `x-goog-api-key`, never in the URL: a URL ends up in
/// error text and logs.
pub async fn list_models_at(
    http: &Client,
    url: &str,
    api_key: &str,
    credential_provider: &str,
) -> Result<Vec<String>, InferenceError> {
    let response = http
        .get(url)
        .header("content-type", "application/json")
        .header("x-goog-api-key", api_key)
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        if status.as_u16() == 429 {
            let error_message =
                parse_error_message(&error_text).unwrap_or_else(|| error_text.clone());
            if has_quota_message(&error_message) {
                return Err(InferenceError::InsufficientQuota {
                    provider: credential_provider.to_string(),
                    message: error_message,
                });
            }
            return Err(InferenceError::RateLimited {
                message: error_message,
            });
        }
        return Err(InferenceError::api_error_from_body(
            status.as_u16(),
            error_text,
        ));
    }

    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse models response: {}", e))
    })?;

    // Google returns { "models": [{ "name": "models/gemini-...", ... }, ...] }
    let models = body["models"]
        .as_array()
        .ok_or_else(|| InferenceError::StreamParse("Missing 'models' array in response".into()))?
        .iter()
        .filter_map(|m| {
            m["name"].as_str().map(|s| {
                // Strip "models/" prefix if present
                s.strip_prefix("models/").unwrap_or(s).to_string()
            })
        })
        .collect();

    Ok(models)
}

/// Send a streaming request to Google Gemini.
pub async fn stream(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    request: InferenceRequest,
    base_url: Option<&str>,
    credential_provider: &str,
) -> Result<InferenceStream, InferenceError> {
    crate::inference::reject_native_responses_items(&request.messages, "Google GenerateContent")
        .map_err(InferenceError::InvalidRequest)?;
    let api_key = credentials
        .get(credential_provider)
        .ok_or_else(|| InferenceError::NoCredentials(credential_provider.to_string()))?;

    let url = generate_content_url(base_url, &request.model.name, &api_key);
    tracing::debug!(
        model = %request.model.name,
        credential_provider = credential_provider,
        configured_base_url = ?base_url,
        api_url = %url,
        "sending generate content inference request"
    );

    let endpoint_key = format!(
        "{}|{}",
        credential_provider,
        base_url.unwrap_or(API_BASE).trim_end_matches('/')
    );
    let body = build_request_for_endpoint(&request, Some(&endpoint_key), false);
    let first_response = http
        .post(&url)
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await?;

    let response = if first_response.status().is_success() {
        first_response
    } else {
        let first_status = first_response.status().as_u16();
        let first_error = first_response.text().await.unwrap_or_default();
        let Some(retry_body) = retry_body_for_400(
            &request,
            body,
            first_status,
            &first_error,
            credential_provider,
            &endpoint_key,
        ) else {
            return Err(gemini_http_error(
                first_status,
                first_error,
                credential_provider,
            ));
        };
        let retry_response = http
            .post(&url)
            .header("content-type", "application/json")
            .json(&retry_body)
            .send()
            .await?;
        if retry_response.status().is_success() {
            retry_response
        } else {
            let retry_status = retry_response.status().as_u16();
            let retry_error = retry_response.text().await.unwrap_or_default();
            return Err(gemini_http_error(
                retry_status,
                retry_error,
                credential_provider,
            ));
        }
    };

    let model = request.model.name.clone();
    let provider_rx = spawn_sse_parser(response, parse_sse_event).await;
    Ok(adapt_provider_stream(model, provider_rx))
}

pub async fn stream_proxy_credits(
    http: &Client,
    signer: &crate::inference::proxy_credits::ProxyCreditsSigner,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    crate::inference::reject_native_responses_items(&request.messages, "Google GenerateContent")
        .map_err(InferenceError::InvalidRequest)?;
    let slug = gemini_model_slug(&request.model.name);
    let path = format!("/v1beta/models/{slug}:streamGenerateContent?alt=sse");
    let initial_request =
        build_request_for_endpoint(&request, Some(PROXY_CREDITS_ENDPOINT_KEY), false);
    let body = serde_json::to_value(&initial_request)?;
    let (first_id, first_response) = signer.post_json(http, &path, &[], &body).await?;

    let (request_id, response) = if first_response.status().is_success() {
        (first_id, first_response)
    } else {
        let first_status = first_response.status().as_u16();
        let first_error = first_response.text().await.unwrap_or_default();
        let Some(retry_request) = retry_body_for_400(
            &request,
            initial_request,
            first_status,
            &first_error,
            "proxy-credits",
            PROXY_CREDITS_ENDPOINT_KEY,
        ) else {
            return Err(gemini_http_error(
                first_status,
                first_error,
                "proxy-credits",
            ));
        };
        let retry_body = serde_json::to_value(&retry_request)?;
        let (retry_id, retry_response) = signer.post_json(http, &path, &[], &retry_body).await?;
        if retry_response.status().is_success() {
            (retry_id, retry_response)
        } else {
            let retry_status = retry_response.status().as_u16();
            let retry_error = retry_response.text().await.unwrap_or_default();
            return Err(gemini_http_error(
                retry_status,
                retry_error,
                "proxy-credits",
            ));
        }
    };

    let guard = crate::inference::cloud::ProxyCreditsStreamGuard::arm(
        request.seat_participant.as_deref(),
        &request_id,
    );
    let model = request.model.name.clone();
    let provider_rx = crate::inference::cloud::spawn_sse_parser_with_guard(
        response,
        Some(guard),
        |event_type, data, mut guard| {
            let chunks = parse_sse_event(event_type, data);
            if let Some(guard) = guard.as_deref_mut() {
                for chunk in &chunks {
                    match chunk {
                        Ok(ProviderChunk::Usage(u)) if u.billed_cost_usd.is_some() => {
                            guard.mark_usage(u.input_tokens, u.output_tokens);
                        }
                        Ok(ProviderChunk::Done { usage, .. })
                            if usage.billed_cost_usd.is_some() =>
                        {
                            guard.mark_usage(usage.input_tokens, usage.output_tokens);
                        }
                        _ => {}
                    }
                }
            }
            chunks
        },
    )
    .await;
    Ok(adapt_provider_stream(model, provider_rx))
}

pub const TRAILING_MODEL_CONTINUATION_TEXT: &str = "Continue.";

pub struct PendingModelCall {
    tool_use_id: String,
    explicit_call_id: Option<String>,
    name: String,
    args: Value,
    thought_signature: Option<String>,
}

pub struct PendingFnResponse {
    tool_use_id: String,
    native_name: Option<String>,
    native_id: Option<String>,
    has_native_meta: bool,
    response: Value,
}

pub fn explicit_gemini_call_id(provider_metadata: Option<&Value>) -> Option<&str> {
    provider_metadata
        .and_then(|m| m.get("geminiExplicitId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

pub(crate) fn is_function_response_part(part: &GeminiPart) -> bool {
    matches!(part, GeminiPart::FunctionResponse { .. })
}

pub(crate) fn push_gemini_parts(
    contents: &mut Vec<GeminiContent>,
    role: &str,
    parts: Vec<GeminiPart>,
) {
    if parts.is_empty() {
        return;
    }
    let is_fn_resp = parts.iter().any(is_function_response_part);
    if let Some(prev) = contents.last_mut().filter(|prev| {
        prev.role == role
            && (role != "user" || prev.parts.iter().any(is_function_response_part) == is_fn_resp)
    }) {
        prev.parts.extend(parts);
    } else {
        contents.push(GeminiContent {
            role: role.into(),
            parts,
        });
    }
}

pub use build::*;
