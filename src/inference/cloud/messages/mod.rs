//! Anthropic Messages API adapter.
//!
//! Implements streaming via SSE with the following event types:
//! - message_start: Contains initial Message object
//! - content_block_start: New content block (text or tool_use)
//! - content_block_delta: Delta for content (text_delta or input_json_delta)
//! - content_block_stop: Content block complete
//! - message_delta: Final message metadata (stop_reason, usage)
//! - message_stop: Stream complete
//!
//! Supported params: temperature, top_p, top_k, max_tokens, tools, tool_choice,
//!                   system, stop_sequences
//! Unsupported (silently ignored): min_p, frequency_penalty, presence_penalty,
//!                                  repetition_penalty, logit_bias, seed, n,
//!                                  best_of, response_format, reasoning, etc.

#![allow(unused_imports)]
pub mod build;
pub mod stream;

pub use build::*;
pub(crate) use stream::*;

use crate::inference::cloud::adapt_provider_stream;
use crate::inference::cloud::spawn_sse_parser;
use crate::inference::cloud::{ProviderChunk, ProviderFinishReason, ProviderUsage};
use crate::inference::{CredentialStore, InferenceError, InferenceRequest, InferenceStream};
use reqwest::Client;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

pub const API_URL: &str = "https://api.anthropic.com/v1/messages";
pub const MODELS_URL: &str = "https://api.anthropic.com/v1/models";
pub const API_VERSION: &str = "2023-06-01";

pub fn anthropic_messages_url(base_url: Option<&str>) -> String {
    let base = base_url.unwrap_or(API_URL).trim_end_matches('/');
    if base.ends_with("/messages") {
        base.to_string()
    } else if base.ends_with("/v1") {
        format!("{}/messages", base)
    } else {
        format!("{}/v1/messages", base)
    }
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

pub fn has_billing_or_quota_message(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("billing") || message.contains("quota")
}

/// List available models from Anthropic.
/// Returns a list of model IDs.
pub async fn list_models(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    credential_provider: &str,
) -> Result<Vec<String>, InferenceError> {
    let api_key = credentials
        .get(credential_provider)
        .ok_or_else(|| InferenceError::NoCredentials(credential_provider.to_string()))?;

    let response = http
        .get(MODELS_URL)
        .header("x-api-key", &api_key)
        .header("anthropic-version", API_VERSION)
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        if status.as_u16() == 429 {
            let error_message =
                parse_error_message(&error_text).unwrap_or_else(|| error_text.clone());
            if has_billing_or_quota_message(&error_message) {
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

    let models = body["data"]
        .as_array()
        .ok_or_else(|| InferenceError::StreamParse("Missing 'data' array in response".into()))?
        .iter()
        .filter_map(|m| m["id"].as_str().map(|s| s.to_string()))
        .collect();

    Ok(models)
}

/// Send a streaming request to Anthropic.
pub async fn stream(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    request: InferenceRequest,
    base_url: Option<&str>,
    credential_provider: &str,
) -> Result<InferenceStream, InferenceError> {
    let api_key = credentials
        .get(credential_provider)
        .ok_or_else(|| InferenceError::NoCredentials(credential_provider.to_string()))?;

    let body = validated_request(&request)?;
    let api_url = anthropic_messages_url(base_url);
    tracing::debug!(
        model = %request.model.name,
        credential_provider = credential_provider,
        configured_base_url = ?base_url,
        api_url = %api_url,
        "sending messages inference request"
    );

    let response = http
        .post(&api_url)
        .header("x-api-key", &api_key)
        .header("anthropic-version", API_VERSION)
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await?;

    finish_messages_response(response, credential_provider, request.model.name, None).await
}

pub async fn stream_proxy_credits(
    http: &Client,
    signer: &crate::inference::proxy_credits::ProxyCreditsSigner,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let seat_participant = request.seat_participant.clone();
    let body = serde_json::to_value(validated_request(&request)?)?;
    let (request_id, response) = signer
        .post_json(
            http,
            "/v1/messages",
            &[("anthropic-version", API_VERSION)],
            &body,
        )
        .await?;
    finish_messages_response(
        response,
        "proxy-credits",
        request.model.name,
        Some((seat_participant, request_id)),
    )
    .await
}

pub async fn finish_messages_response(
    response: reqwest::Response,
    credential_provider: &str,
    model: String,
    credits_meta: Option<(Option<String>, String)>,
) -> Result<InferenceStream, InferenceError> {
    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        if status.as_u16() == 429 {
            let error_message =
                parse_error_message(&error_text).unwrap_or_else(|| error_text.clone());
            if has_billing_or_quota_message(&error_message) {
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

    let credits_guard = credits_meta.map(|(seat, id)| {
        crate::inference::cloud::ProxyCreditsStreamGuard::arm(seat.as_deref(), &id)
    });
    let mut state = AnthropicStreamState::default();
    let provider_rx = crate::inference::cloud::spawn_sse_parser_with_guard(
        response,
        credits_guard,
        move |event_type, data, mut guard| {
            let chunks = parse_sse_event(event_type, data, &mut state);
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
