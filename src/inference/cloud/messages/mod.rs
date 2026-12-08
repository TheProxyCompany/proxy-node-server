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
pub mod stream;

use crate::inference::cloud::spawn_sse_parser;
use crate::inference::cloud::{
    ProviderChunk, ProviderFinishReason, ProviderUsage, adapt_provider_stream,
};
use crate::inference::{
    ContentBlock, CredentialStore, ImageSource, InferenceError, InferenceRequest, InferenceStream,
    OMITTED_VIDEO_NOTICE, Role, ToolChoice,
};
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

    // Anthropic returns { "data": [{ "id": "model-name", ... }, ...] }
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

    finish_messages_response(response, credential_provider, request.model.name).await
}

pub async fn stream_proxy_credits(
    http: &Client,
    signer: &crate::inference::proxy_credits::ProxyCreditsSigner,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let body = serde_json::to_value(validated_request(&request)?)?;
    let response = signer
        .post_json(
            http,
            "/v1/messages",
            &[("anthropic-version", API_VERSION)],
            &body,
        )
        .await?;
    finish_messages_response(response, "proxy-credits", request.model.name).await
}

pub(crate) fn validated_request(
    request: &InferenceRequest,
) -> Result<AnthropicRequest, InferenceError> {
    for message in &request.messages {
        for block in crate::inference::anthropic_reasoning::history_blocks(&message.content) {
            crate::inference::anthropic_reasoning::validate_block(&block, true)?;
        }
    }
    Ok(build_request(request))
}

pub async fn finish_messages_response(
    response: reqwest::Response,
    credential_provider: &str,
    model: String,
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

    let mut state = AnthropicStreamState::default();
    let provider_rx = spawn_sse_parser(response, move |event_type, data| {
        parse_sse_event(event_type, data, &mut state)
    })
    .await;
    Ok(adapt_provider_stream(model, provider_rx))
}

/// Build Anthropic API request body.
///
/// Uses supported params, ignores the rest (orchard-specific features).
pub fn default_anthropic_max_tokens(model_name: &str, thinking: Option<&Value>) -> u32 {
    let lower = model_name.to_ascii_lowercase();
    let base: u32 = if lower.contains("claude-4")
        || lower.contains("claude-5")
        || lower.contains("-4-")
        || lower.contains("-5-")
        || lower.contains("opus-4")
        || lower.contains("opus-5")
        || lower.contains("sonnet-4")
        || lower.contains("sonnet-5")
        || lower.contains("haiku-4")
        || lower.contains("haiku-5")
    {
        64_000
    } else {
        8_192
    };
    let budget = thinking
        .and_then(|t| t.get("budget_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    if budget > 0 {
        base.max(budget.saturating_add(4_096))
    } else {
        base
    }
}

pub(crate) fn build_request(request: &InferenceRequest) -> AnthropicRequest {
    let mut messages: Vec<AnthropicMessage> = Vec::new();
    let leading_system_count = if request.system.is_none() {
        let count = request
            .messages
            .iter()
            .take_while(|m| m.role == Role::System)
            .count();
        if count < request.messages.len() {
            count
        } else {
            0
        }
    } else {
        0
    };
    let conversation_messages = &request.messages[leading_system_count..];
    for m in conversation_messages {
        let name_prefix = m.name.as_deref();
        let mut is_first_text = true;
        let role = match m.role {
            Role::User => "user".to_string(),
            Role::Assistant => "assistant".to_string(),
            Role::System => "user".to_string(),
        };
        let parts: Vec<AnthropicContent> = m
            .content
            .iter()
            .filter_map(|block| {
                Some(match block {
                    ContentBlock::ProviderReasoning { provider, block } => {
                        if provider != "anthropic" {
                            return None;
                        }
                        match block["type"].as_str() {
                            Some("thinking") => AnthropicContent::Thinking {
                                thinking: block["thinking"].as_str()?.into(),
                                signature: block["signature"].as_str()?.into(),
                            },
                            Some("redacted_thinking") => AnthropicContent::RedactedThinking {
                                data: block["data"].as_str()?.into(),
                            },
                            _ => return None,
                        }
                    }
                    ContentBlock::Text {
                        text,
                        cache_control,
                    } => {
                        if text.is_empty() {
                            return None;
                        }
                        let text = if is_first_text {
                            is_first_text = false;
                            if let Some(name) = name_prefix {
                                format!("[{}]: {}", name, text)
                            } else {
                                text.clone()
                            }
                        } else {
                            text.clone()
                        };
                        if text.is_empty() {
                            return None;
                        }
                        AnthropicContent::Text {
                            text,
                            cache_control: cache_control.clone(),
                        }
                    }
                    ContentBlock::Image { source } => {
                        let normalized = source.clone().into_normalized();
                        if normalized.is_video() {
                            AnthropicContent::Text {
                                text: OMITTED_VIDEO_NOTICE.to_string(),
                                cache_control: None,
                            }
                        } else {
                            match normalized {
                                ImageSource::Base64 { media_type, data } => {
                                    AnthropicContent::Image {
                                        source: AnthropicImageSource::Base64 { media_type, data },
                                        cache_control: None,
                                    }
                                }
                                ImageSource::Url { url, .. } => AnthropicContent::Image {
                                    source: AnthropicImageSource::Url { url },
                                    cache_control: None,
                                },
                            }
                        }
                    }
                    ContentBlock::ToolUse {
                        id, name, input, ..
                    } => {
                        let normalized_input = match input {
                            serde_json::Value::Object(_) => input.clone(),
                            serde_json::Value::String(s) => {
                                serde_json::from_str::<serde_json::Value>(s)
                                    .ok()
                                    .filter(|v| v.is_object())
                                    .unwrap_or_else(|| serde_json::json!({}))
                            }
                            _ => serde_json::json!({}),
                        };
                        AnthropicContent::ToolUse {
                            id: id.clone(),
                            name: name.clone(),
                            input: normalized_input,
                            cache_control: None,
                        }
                    }
                    ContentBlock::ToolResult {
                        tool_use_id,
                        content,
                        is_error,
                        cache_control,
                        ..
                    } => AnthropicContent::ToolResult {
                        tool_use_id: tool_use_id.clone(),
                        content: content.clone(),
                        is_error: *is_error,
                        cache_control: cache_control.clone(),
                    },
                })
            })
            .collect();
        if parts.is_empty() {
            continue;
        }
        if let Some(prev) = messages.last_mut().filter(|prev| prev.role == role) {
            prev.content.extend(parts);
            if prev
                .content
                .iter()
                .any(|p| matches!(p, AnthropicContent::ToolResult { .. }))
            {
                prev.content
                    .sort_by_key(|p| !matches!(p, AnthropicContent::ToolResult { .. }));
            }
        } else {
            messages.push(AnthropicMessage {
                role,
                content: parts,
            });
        }
    }

    // A caller that marked its own blocks owns placement. An unmarked request gets one
    // marker on the last tool, the system block and the top-level tail, so a caller's
    // 1-hour TTL never follows a 5-minute entry.
    let caller_tail = request
        .model
        .request_config
        .as_ref()
        .and_then(|config| config.get("cache_control"))
        .filter(|value| !value.is_null())
        .cloned();
    let default_mark = (!request.carries_cache_marks())
        .then(|| caller_tail.unwrap_or_else(|| serde_json::json!({"type": "ephemeral"})));

    let mut system_blocks: Vec<AnthropicSystemBlock> = Vec::new();
    if let Some(text) = request.system.as_ref().filter(|s| !s.trim().is_empty()) {
        system_blocks.push(AnthropicSystemBlock {
            block_type: "text",
            text: text.clone(),
            cache_control: None,
        });
    } else if leading_system_count > 0 {
        for sys_msg in &request.messages[..leading_system_count] {
            for block in &sys_msg.content {
                if let ContentBlock::Text {
                    text,
                    cache_control,
                } = block
                    && !text.trim().is_empty()
                {
                    system_blocks.push(AnthropicSystemBlock {
                        block_type: "text",
                        text: text.clone(),
                        cache_control: cache_control.clone(),
                    });
                }
            }
        }
    }
    if let Some(mark) = &default_mark {
        if let Some(last_sys) = system_blocks.last_mut() {
            last_sys.cache_control = Some(mark.clone());
        }
        // Cache breakpoints (up to Anthropic's 4-breakpoint limit):
        // 1. tools.last() caches the tool definitions
        // 2. system.last() caches tools + system
        // 3. when messages.len() > 8, an intermediate compacted-epoch anchor ~6
        //    messages back preserves cache hits across sliding screenshot eviction
        // 4. top-level cache_control caches the latest turn prefix
        if messages.len() > 8 {
            let anchor_idx = messages.len() - 7;
            for msg in messages[..=anchor_idx].iter_mut().rev() {
                if msg.set_last_cache_control(mark.clone()) {
                    break;
                }
            }
        }
    }

    let tools: Option<Vec<AnthropicTool>> = request.core_tools.as_ref().map(|tools| {
        let mut tools: Vec<AnthropicTool> = tools
            .iter()
            .map(|t| AnthropicTool {
                name: t.name.clone(),
                description: t.description.clone(),
                input_schema: flatten_root_schema_unions(&t.input_schema),
                cache_control: None,
            })
            .collect();
        if let (Some(last), Some(mark)) = (tools.last_mut(), &default_mark) {
            last.cache_control = Some(mark.clone());
        }
        tools
    });

    let tool_choice = request.tool_choice.as_ref().map(|tc| match tc {
        ToolChoice::Auto => AnthropicToolChoice::Auto,
        ToolChoice::Required => AnthropicToolChoice::Any,
        ToolChoice::None => AnthropicToolChoice::None,
        ToolChoice::Tool { name } => AnthropicToolChoice::Tool { name: name.clone() },
    });

    let thinking = request
        .model
        .request_config
        .as_ref()
        .and_then(|config| config.get("thinking"))
        .cloned()
        .or_else(|| {
            if request.reasoning == Some(false)
                || matches!(request.reasoning_effort.as_deref(), Some("none"))
            {
                None
            } else if matches!(request.reasoning_effort.as_deref(), Some("adaptive")) {
                Some(serde_json::json!({"type": "adaptive"}))
            } else {
                None
            }
        });
    let max_tokens =
        Some(request.max_tokens.unwrap_or_else(|| {
            default_anthropic_max_tokens(&request.model.name, thinking.as_ref())
        }));

    AnthropicRequest {
        model: request.model.name.clone(),
        cache_control: default_mark,
        messages,
        system: (!system_blocks.is_empty()).then_some(system_blocks),
        max_tokens,
        // Supported sampling params
        temperature: request.temperature,
        top_p: request.top_p,
        top_k: request.top_k,
        stop_sequences: request.stop_sequences.clone(),
        thinking,
        output_config: request.reasoning_effort.as_deref().and_then(|effort| {
            match effort.trim().to_ascii_lowercase().as_str() {
                "adaptive" | "none" | "" => None,
                "xhigh" | "max" => Some(serde_json::json!({"effort": "max"})),
                other => Some(serde_json::json!({"effort": other})),
            }
        }),
        // Tools
        tools,
        tool_choice,
        stream: true,
        // Note: The following are silently ignored (not supported by Anthropic):
        // - min_p, frequency_penalty, presence_penalty, repetition_penalty
        // - logit_bias, seed, n, best_of, final_candidates
        // - response_format, reasoning, reasoning_effort, task_name, top_logprobs
    }
}

pub fn flatten_root_schema_unions(schema: &Value) -> Value {
    let mut out = schema.clone();
    if let Some(obj) = out.as_object_mut() {
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(Value::Array(branches)) = obj.remove(key) {
                for b in branches {
                    if let Some(props) = b.get("properties").and_then(Value::as_object)
                        && let Some(rp) = obj
                            .entry("properties")
                            .or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                    {
                        for (k, v) in props {
                            rp.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
            }
        }
    }
    out
}

pub(crate) use stream::*;
