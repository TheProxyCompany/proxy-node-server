//! OpenAI Chat Completions API adapter.
//!
//! Implements streaming via SSE with `chat.completion.chunk` objects.

#![allow(unused_imports)]
pub mod build;
mod metadata;
pub mod stream;
pub(crate) use metadata::{
    google_extra_content, message_google_metadata, signature, valid_thought_signature_str,
};
pub use metadata::{
    google_tool_extra_content, google_tool_metadata, is_gemini_model, targets_gemini,
    valid_thought_signature,
};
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

    let gemini = targets_gemini(&request);
    let anthropic = anthropic_reasoning::is_anthropic_model_id(&request.model);
    Ok(stream_response_with_flags(response, request.model.name, gemini, anthropic).await)
}

/// Parse the shared OpenAI streaming protocol, including incremental tool calls and trailing usage.
pub async fn stream_response(response: reqwest::Response, model: String) -> InferenceStream {
    let gemini = is_gemini_model(&model);
    let anthropic = anthropic_reasoning::is_anthropic_model(&model);
    stream_response_with_flags(response, model, gemini, anthropic).await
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
    stream_response_with_flags(response, model.name.clone(), gemini, anthropic).await
}

async fn stream_response_with_flags(
    response: reqwest::Response,
    model: String,
    gemini: bool,
    anthropic: bool,
) -> InferenceStream {
    let mut parse_state = StreamParseState {
        started: false,
        gemini,
        anthropic,
        ..Default::default()
    };
    let provider_rx = spawn_sse_parser(response, move |event_type, data| {
        parse_sse_event_with_state(event_type, data, &mut parse_state)
    })
    .await;
    adapt_provider_stream(model, provider_rx)
}

pub fn is_openrouter_route(base_url: Option<&str>, credential_provider: &str) -> bool {
    credential_provider.eq_ignore_ascii_case("openrouter")
        || base_url
            .map(|url| url.to_ascii_lowercase().contains("openrouter.ai"))
            .unwrap_or(false)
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
