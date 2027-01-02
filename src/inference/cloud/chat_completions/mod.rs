//! OpenAI Chat Completions API adapter.
//!
//! Implements streaming via SSE with `chat.completion.chunk` objects.

#![allow(unused_imports)]
pub mod build;
pub mod stream;
#[path = "../chat_completions_types.rs"]
pub(crate) mod types;

pub use build::*;
use types::*;

use crate::inference::anthropic_reasoning::{self, ThinkingStreamState};
use crate::inference::cloud::openai_compatible;
use crate::inference::cloud::spawn_sse_parser;
use crate::inference::cloud::{
    ProviderChunk, ProviderFinishReason, ProviderUsage, adapt_provider_stream,
};
use crate::inference::openrouter_reasoning::{self, ReasoningDetailsStreamState};
use crate::inference::{CredentialStore, InferenceError, InferenceRequest, InferenceStream};
use reqwest::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

pub use crate::inference::cloud::openai_compatible::list_models;
use crate::inference::cloud::openai_compatible::resolve_api_key;

pub async fn stream(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    mut request: InferenceRequest,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<InferenceStream, InferenceError> {
    let api_key = resolve_api_key(credentials, credential_provider)?;
    let credential_provider_label = credential_provider.unwrap_or("openai-compatible");
    let is_openrouter_route = is_openrouter_route(base_url, credential_provider_label);
    if request.model.endpoint.as_deref() != base_url {
        request.model.endpoint = base_url.map(str::to_owned);
    }
    let body = merged_request_body(&request, is_openrouter_route)?;
    let api_url = openai_compatible::api_url(base_url, "chat/completions");
    tracing::debug!(
        model = %request.model.name,
        credential_provider = credential_provider_label,
        configured_base_url = ?base_url,
        api_url = %api_url,
        "sending chat completions inference request"
    );

    let mut request_builder = http
        .post(&api_url)
        .header("content-type", "application/json");
    if let Some(api_key) = api_key {
        request_builder = request_builder.header("Authorization", format!("Bearer {api_key}"));
    }
    if is_openrouter_route {
        request_builder = request_builder
            .header("HTTP-Referer", "https://theproxycompany.com")
            .header("X-Title", "Proxy");
    }
    let response = request_builder.json(&body).send().await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(openai_compatible::error_from_body(
            status,
            error_text,
            credential_provider_label,
        ));
    }

    Ok(stream_response_for_model(response, &request.model).await)
}

/// Parse the shared OpenAI streaming protocol, including incremental tool calls and trailing usage.
pub async fn stream_response(response: reqwest::Response, model: String) -> InferenceStream {
    let gemini = is_gemini_model(&model);
    let anthropic = anthropic_reasoning::is_anthropic_model(&model);
    stream_response_with_flags(response, model, gemini, anthropic, None).await
}

pub async fn stream_response_for_model(
    response: reqwest::Response,
    model: &crate::inference::ModelId,
) -> InferenceStream {
    let gemini = model.api_format == crate::inference::ApiFormat::GenerateContent
        || model
            .auth_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("google") || p.eq_ignore_ascii_case("gemini"))
        || is_gemini_model(&model.name);
    let anthropic = anthropic_reasoning::is_anthropic_model_id(model);
    stream_response_with_flags(response, model.name.clone(), gemini, anthropic, None).await
}

pub async fn stream_response_with_guard(
    response: reqwest::Response,
    model: String,
    credits_guard: Option<crate::inference::cloud::ProxyCreditsStreamGuard>,
) -> InferenceStream {
    let gemini = is_gemini_model(&model);
    let anthropic = anthropic_reasoning::is_anthropic_model(&model);
    stream_response_with_flags(response, model, gemini, anthropic, credits_guard).await
}

async fn stream_response_with_flags(
    response: reqwest::Response,
    model: String,
    gemini: bool,
    anthropic: bool,
    credits_guard: Option<crate::inference::cloud::ProxyCreditsStreamGuard>,
) -> InferenceStream {
    let mut parse_state = StreamParseState {
        started: false,
        gemini,
        anthropic,
        ..Default::default()
    };
    let provider_rx = crate::inference::cloud::spawn_sse_parser_with_guard(
        response,
        credits_guard,
        move |event_type, data, mut guard| {
            let chunks = parse_sse_event_with_state(event_type, data, &mut parse_state);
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
    adapt_provider_stream(model, provider_rx)
}

pub fn is_openrouter_route(base_url: Option<&str>, credential_provider: &str) -> bool {
    credential_provider.eq_ignore_ascii_case("openrouter")
        || base_url
            .map(|url| url.to_ascii_lowercase().contains("openrouter.ai"))
            .unwrap_or(false)
}

/// Restrict Google replay metadata to Google/Gemini provider routes.
pub fn is_gemini_model(model: &str) -> bool {
    let model = model
        .trim()
        .strip_prefix("proxy-credits:")
        .unwrap_or(model.trim());
    let lower = model.to_ascii_lowercase();
    lower.starts_with("google/") || lower.starts_with("gemini/")
}

pub fn targets_gemini(request: &InferenceRequest) -> bool {
    request.model.api_format == crate::inference::ApiFormat::GenerateContent
        || request
            .model
            .auth_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("google") || p.eq_ignore_ascii_case("gemini"))
        || is_gemini_model(&request.model.name)
        || request
            .model
            .proxy_credits_model
            .as_ref()
            .is_some_and(|paid| {
                is_gemini_model(&paid.api_model_id) || is_gemini_model(&paid.stripe_model_id)
            })
}

fn is_xai_model(model: &str) -> bool {
    let model = model.trim().to_ascii_lowercase();
    let model = model
        .strip_prefix("proxy-credits:")
        .unwrap_or(&model)
        .trim();
    model.starts_with("xai/") || model.starts_with("x-ai/") || model.starts_with("grok-")
}

fn targets_xai(request: &InferenceRequest) -> bool {
    let model = &request.model;
    model.auth_provider.as_deref().is_some_and(|provider| {
        provider.eq_ignore_ascii_case("xai") || provider.eq_ignore_ascii_case("x-ai")
    }) || is_xai_model(&model.name)
        || model.proxy_credits_model.as_ref().is_some_and(|paid| {
            is_xai_model(&paid.api_model_id) || is_xai_model(&paid.stripe_model_id)
        })
        || model.endpoint.as_deref().is_some_and(|endpoint| {
            reqwest::Url::parse(endpoint).is_ok_and(|url| url.host_str() == Some("api.x.ai"))
        })
}

pub fn valid_thought_signature(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|signature| !signature.is_empty() && signature.len() <= 131_072)
}

/// Preserve the opaque signature, never arbitrary provider fields.
pub fn google_tool_metadata(tool_call: &Value) -> Option<Value> {
    valid_thought_signature(&tool_call["extra_content"]["google"]["thought_signature"])
        .map(|signature| serde_json::json!({ "thoughtSignature": signature }))
}

pub fn google_tool_extra_content(model: &str, metadata: Option<&Value>) -> Option<Value> {
    if !is_gemini_model(model) {
        return None;
    }
    metadata
        .and_then(|metadata| valid_thought_signature(&metadata["thoughtSignature"]))
        .map(|signature| serde_json::json!({ "google": { "thought_signature": signature } }))
}

pub fn non_empty_tool_name(name: &str) -> String {
    if name.trim().is_empty() {
        "unnamed_tool".to_string()
    } else {
        name.to_string()
    }
}

pub(crate) use stream::*;

fn chat_response_format(value: &Value) -> Option<Value> {
    if value.is_null() {
        return None;
    }
    if let Some(inner) = value.get("format") {
        return chat_response_format(inner);
    }
    match value.get("type").and_then(Value::as_str) {
        Some("text") => Some(serde_json::json!({ "type": "text" })),
        Some("json_object") => Some(serde_json::json!({ "type": "json_object" })),
        Some("json_schema") => {
            let spec = value
                .get("json_schema")
                .filter(|v| v.is_object())
                .unwrap_or(value);
            let mut js = serde_json::Map::new();
            js.insert(
                "name".to_string(),
                spec.get("name")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!("response")),
            );
            js.insert(
                "schema".to_string(),
                spec.get("schema")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({ "type": "object" })),
            );
            if let Some(strict) = spec.get("strict").filter(|v| !v.is_null()) {
                js.insert("strict".to_string(), strict.clone());
            }
            if let Some(desc) = spec.get("description").filter(|v| !v.is_null()) {
                js.insert("description".to_string(), desc.clone());
            }
            Some(serde_json::json!({
                "type": "json_schema",
                "json_schema": Value::Object(js),
            }))
        }
        _ => Some(serde_json::json!({
            "type": "json_schema",
            "json_schema": {
                "name": "response",
                "schema": value,
            }
        })),
    }
}
