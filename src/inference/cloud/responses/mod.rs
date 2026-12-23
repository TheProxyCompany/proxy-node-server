//! OpenAI Responses API adapter.
//!
//! Uses `/v1/responses` with typed SSE events.

pub mod compact;
pub mod sse;
pub use compact::*;

use crate::inference::cloud::openai_compatible;
use crate::inference::cloud::spawn_sse_parser;
use crate::inference::responses_wire::{
    ContentPartAddedEvent, ContentPartDoneEvent, FunctionCallArgumentsDeltaEvent,
    FunctionCallArgumentsDoneEvent, OutputItemAddedEvent, OutputItemDoneEvent,
    OutputTextDeltaEvent, OutputTextDoneEvent, ReasoningDeltaEvent, ReasoningDoneEvent,
    ReasoningSummaryTextDeltaEvent, ReasoningSummaryTextDoneEvent, ResponseCompletedEvent,
    ResponseCreatedEvent, ResponseEvent, ResponseFailedEvent, ResponseInProgressEvent,
    ResponseIncompleteEvent, ResponseOutputItem, ResponseSnapshot, StreamErrorDetail,
    StreamErrorEvent,
};
use crate::inference::stream::{InferenceStreamMetadataHandle, ResponseFrame, TurnUsageExtras};
use crate::inference::{
    ContentBlock, CredentialStore, InferenceError, InferenceRequest, InferenceStream, Message,
    OMITTED_VIDEO_NOTICE, Role, ToolChoice,
};
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::sync::Arc;

pub use crate::inference::cloud::openai_compatible::list_models;
use crate::inference::cloud::openai_compatible::resolve_api_key;

/// Send a streaming request to the OpenAI Responses API.
pub async fn stream(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    request: InferenceRequest,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<InferenceStream, InferenceError> {
    let api_key = resolve_api_key(credentials, credential_provider)?;

    let credential_provider_label = credential_provider.unwrap_or("openai-compatible");
    let body = build_request(&request);
    let api_url = openai_compatible::api_url(base_url, "responses");
    tracing::debug!(
        model = %request.model.name,
        credential_provider = credential_provider_label,
        configured_base_url = ?base_url,
        api_url = %api_url,
        "sending responses inference request"
    );

    let mut request_builder = http
        .post(&api_url)
        .header("content-type", "application/json");
    if let Some(api_key) = api_key {
        request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
    }
    let response = request_builder.json(&body).send().await?;

    finish_responses_stream(response, credential_provider_label, &request).await
}

pub async fn stream_proxy_credits(
    http: &Client,
    signer: &crate::inference::proxy_credits::ProxyCreditsSigner,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let body = build_request(&request);
    let response = signer.post_json(http, "/v1/responses", &[], &body).await?;
    finish_responses_stream(response, "proxy-credits", &request).await
}

/// Build a Responses API payload compatible with `chatgpt.com/backend-api/codex/responses`.
pub fn build_codex_subscription_request(request: &InferenceRequest) -> Value {
    let mut body = build_request(request);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("store".to_string(), Value::Bool(false));
        obj.insert("stream".to_string(), Value::Bool(true));
        if obj
            .get("instructions")
            .is_none_or(|v| v.is_null() || !v.is_string())
        {
            obj.insert("instructions".to_string(), Value::String(String::new()));
        }
        // The ChatGPT Codex Responses endpoint rejects sampling knobs with HTTP 400.
        obj.remove("temperature");
        obj.remove("top_p");
    }
    body
}

async fn send_codex_subscription_once(
    http: &Client,
    token: &crate::codex_mesh::CodexOAuthToken,
    body: &Value,
) -> Result<reqwest::Response, InferenceError> {
    let mut builder = http
        .post(crate::codex_mesh::DEFAULT_CHATGPT_CODEX_RESPONSES_URL)
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("originator", "codex_cli_rs")
        .header("Authorization", format!("Bearer {}", token.access_token));
    if let Some(account_id) = token.account_id.as_deref() {
        builder = builder.header("ChatGPT-Account-Id", account_id);
    }
    Ok(builder.json(body).send().await?)
}

/// Send a streaming Responses API request directly to ChatGPT's Codex backend
/// using the user's local Codex OAuth credentials (`$CODEX_HOME/auth.json` or `~/.codex/auth.json`).
pub async fn stream_codex_subscription(
    http: &Client,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let mut token = crate::codex_mesh::read_local_codex_oauth_token(None)
        .ok_or_else(|| InferenceError::NoCredentials("codex-subscription".to_string()))?;
    if token.is_expired_with_skew(60) {
        if !token.has_refresh_token {
            return Err(InferenceError::ApiError {
                status: 401,
                message: "Local Codex OAuth access token expired and no refresh token is available"
                    .to_string(),
                error_type: Some("authentication_error".to_string()),
                code: Some("token_expired".to_string()),
            });
        }
        let http_clone = http.clone();
        token = crate::codex_mesh::shared_codex_refresh_coordinator()
            .refresh_once(None, Some(token.access_token.as_str()), move || {
                Box::pin(async move {
                    crate::codex_mesh::refresh_local_codex_oauth_token(&http_clone, None)
                        .await
                        .map(|_| ())
                })
            })
            .await
            .map_err(|msg| InferenceError::ApiError {
                status: 401,
                message: msg,
                error_type: Some("authentication_error".to_string()),
                code: Some("token_refresh_failed".to_string()),
            })?;
    }

    let body = build_codex_subscription_request(&request);
    tracing::debug!(
        model = %request.model.name,
        api_url = crate::codex_mesh::DEFAULT_CHATGPT_CODEX_RESPONSES_URL,
        "sending codex subscription responses inference request"
    );

    let response = send_codex_subscription_once(http, &token, &body).await?;
    let response =
        if response.status() == reqwest::StatusCode::UNAUTHORIZED && token.has_refresh_token {
            let http_clone = http.clone();
            match crate::codex_mesh::shared_codex_refresh_coordinator()
                .refresh_once(None, Some(token.access_token.as_str()), move || {
                    Box::pin(async move {
                        crate::codex_mesh::refresh_local_codex_oauth_token(&http_clone, None)
                            .await
                            .map(|_| ())
                    })
                })
                .await
            {
                Ok(refreshed) => send_codex_subscription_once(http, &refreshed, &body).await?,
                Err(_) => response,
            }
        } else {
            response
        };

    finish_responses_stream(response, "codex-subscription", &request).await
}

async fn finish_responses_stream(
    response: reqwest::Response,
    credential_provider_label: &str,
    request: &InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(openai_compatible::error_from_body(
            status,
            error_text,
            credential_provider_label,
        ));
    }

    let mut sequence_number = 0u64;
    let metadata = InferenceStreamMetadataHandle::default();
    let parser_metadata = metadata.clone();
    if request.native_responses.is_some() {
        let events_rx = spawn_sse_parser(response, move |kind, data| {
            if data.is_empty() {
                return vec![];
            }
            let mut events =
                parse_sse_event(kind, data, &mut sequence_number, &parser_metadata).into_iter();
            let event = match events.next().transpose() {
                Ok(e) => e,
                Err(e) => return vec![Err(e)],
            };
            let mut frames = vec![Ok(ResponseFrame {
                event,
                wire: Some((kind.to_string(), data.to_string())),
            })];
            frames.extend(events.map(|event| event.map(Into::into)));
            frames
        })
        .await;
        return Ok(InferenceStream::from_responses(events_rx, metadata));
    }
    let events_rx = spawn_sse_parser(response, move |event_type, data| {
        parse_sse_event(event_type, data, &mut sequence_number, &parser_metadata)
    })
    .await;
    Ok(InferenceStream::from_channel_with_metadata(
        events_rx, metadata,
    ))
}

/// Render messages into Responses API input items.
/// Sanitize a tool name for the OpenAI Responses API (`^[a-zA-Z0-9_-]+$`, max 64 chars).
pub fn sanitize_tool_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.len() > 64
        && (trimmed.contains(' ')
            || trimmed.contains('/')
            || trimmed.contains("&&")
            || trimmed.contains('|')
            || trimmed.contains(';'))
    {
        return "Bash".to_string();
    }
    let mut any_replaced = false;
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                any_replaced = true;
                '_'
            }
        })
        .collect();
    let truncated = sanitized.len() > 64;
    if any_replaced || truncated {
        tracing::warn!(
            original_len = name.len(),
            sanitized_len = if truncated { 64 } else { sanitized.len() },
            truncated,
            chars_replaced = any_replaced,
            original_preview = ?name.chars().take(60).collect::<String>(),
            "sanitize_tool_name: name required cleanup"
        );
    }
    if sanitized.is_empty() {
        // The API rejects an empty name outright ("Invalid 'input[N].name':
        // empty string") - and one corrupt historical tool call then bricks
        // every compaction of that thread forever.
        tracing::warn!("sanitize_tool_name: empty name replaced");
        return "unnamed_tool".to_string();
    }
    if truncated {
        sanitized[..64].to_string()
    } else {
        sanitized
    }
}

pub fn input_items(messages: &[Message]) -> Vec<Value> {
    let mut input = Vec::<Value>::new();
    // The API rejects a function_call_output whose call_id has no
    // function_call earlier in the window ("No tool call found for function
    // call output with call_id ...") - a window cut mid-turn then bricks every
    // compaction of the thread. Orphaned outputs are dropped instead.
    let mut seen_call_ids = std::collections::HashSet::<&str>::new();
    let mut custom_ids = std::collections::HashSet::new();
    for message in messages {
        for block in &message.content {
            if let ContentBlock::ToolUse { id, .. } = block {
                seen_call_ids.insert(id.as_str());
            }
        }
    }

    for message in messages {
        let mut parts = Vec::<Value>::new();
        let role = match message.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::System => "system",
        };

        let flush_parts = |input: &mut Vec<Value>, parts: &mut Vec<Value>| {
            if !parts.is_empty() {
                input.push(json!({
                    "type": "message",
                    "role": role,
                    "content": std::mem::take(parts),
                }));
            }
        };

        for block in &message.content {
            match block {
                ContentBlock::ProviderReasoning { .. } => {}
                ContentBlock::ResponsesItem { item } => {
                    flush_parts(&mut input, &mut parts);
                    input.push(item.clone());
                }
                ContentBlock::Text { text, .. } => {
                    let text_type = if role == "assistant" {
                        "output_text"
                    } else {
                        "input_text"
                    };
                    parts.push(json!({
                        "type": text_type,
                        "text": text,
                    }));
                }
                ContentBlock::Image { source } => {
                    if source.is_video() {
                        let text_type = if role == "assistant" {
                            "output_text"
                        } else {
                            "input_text"
                        };
                        parts.push(json!({
                            "type": text_type,
                            "text": OMITTED_VIDEO_NOTICE,
                        }));
                    } else {
                        parts.push(json!({
                            "type": "input_image",
                            "image_url": source.to_url_string(),
                        }));
                    }
                }
                ContentBlock::ToolUse {
                    id,
                    name,
                    input: args,
                    provider_metadata,
                } => {
                    flush_parts(&mut input, &mut parts);
                    if provider_metadata
                        .as_ref()
                        .is_some_and(|v| v["type"] == "custom_tool_call")
                        && let Some(raw) = args["input"].as_str()
                    {
                        custom_ids.insert(id.as_str());
                        input.push(json!({"type":"custom_tool_call", "call_id":id,"name":name,"input":raw}));
                        continue;
                    }
                    input.push(json!({
                        "type": "function_call",
                        "call_id": id,
                        "name": sanitize_tool_name(name),
                        "arguments": serde_json::to_string(args).unwrap_or_default(),
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                    ..
                } => {
                    flush_parts(&mut input, &mut parts);
                    if !seen_call_ids.contains(tool_use_id.as_str()) {
                        tracing::warn!(
                            call_id = %tool_use_id,
                            "dropping orphaned tool result: no matching call in the window"
                        );
                        continue;
                    }
                    input.push(json!({
                        "type": if custom_ids.contains(tool_use_id.as_str()) {"custom_tool_call_output"} else {"function_call_output"},
                        "call_id": tool_use_id,
                        "output": content,
                    }));
                }
            }
        }

        flush_parts(&mut input, &mut parts);
    }

    input
}

pub fn build_request(request: &InferenceRequest) -> Value {
    let native = request.native_responses.as_deref();
    let has_native_field = |key: &str| native.is_some_and(|n| n.fields.contains_key(key));

    let tools = (!has_native_field("tools"))
        .then_some(request.core_tools.as_ref())
        .flatten()
        .map(|tools| {
            tools
                .iter()
                .map(|tool| {
                    json!({
                        "type": "function",
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": crate::inference::cloud::messages::flatten_root_schema_unions(&tool.input_schema),
                    })
                })
                .collect::<Vec<_>>()
        });

    let tool_choice = (!has_native_field("tool_choice"))
        .then_some(request.tool_choice.as_ref())
        .flatten()
        .map(|choice| match choice {
            ToolChoice::Auto => json!("auto"),
            ToolChoice::Required => json!("required"),
            ToolChoice::None => json!("none"),
            ToolChoice::Tool { name } => json!({
                "type": "function",
                "name": name,
            }),
        });

    let mut body = serde_json::Map::<String, Value>::new();
    body.insert("model".to_string(), json!(request.model.name));
    if native.is_none_or(|n| n.input.is_none()) {
        body.insert("input".into(), Value::Array(input_items(&request.messages)));
    }
    body.insert("stream".to_string(), Value::Bool(true));
    if let Some(instructions) = request.system.as_ref() {
        body.insert("instructions".to_string(), json!(instructions));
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
    if !has_native_field("reasoning")
        && let Some(reasoning_effort) = request.reasoning_effort.as_deref()
    {
        let normalized = reasoning_effort.trim().to_ascii_lowercase();
        if normalized != "adaptive" && !normalized.is_empty() {
            let mapped = if normalized == "max" {
                "xhigh"
            } else {
                normalized.as_str()
            };
            body.insert(
                "reasoning".to_string(),
                json!({
                    "effort": mapped,
                }),
            );
        }
    }
    if let Some(tools) = tools {
        body.insert("tools".to_string(), Value::Array(tools));
    }
    if let Some(tool_choice) = tool_choice {
        body.insert("tool_choice".to_string(), tool_choice);
    }
    if !has_native_field("text")
        && let Some(text) = request.response_format.as_ref().filter(|v| !v.is_null())
    {
        body.insert("text".to_string(), responses_text_config(text));
    }
    if let Some(parallel) = request.parallel_tool_calls {
        body.insert("parallel_tool_calls".to_string(), Value::Bool(parallel));
    }

    if let Some(native) = native {
        native.merge_into_body(&mut body);
    }
    Value::Object(body)
}

pub fn responses_text_config(value: &Value) -> Value {
    if value.get("format").is_some() {
        return value.clone();
    }
    let format = match value.get("type").and_then(Value::as_str) {
        Some("json_schema") => {
            let schema_obj = value.get("json_schema").cloned().unwrap_or_default();
            let mut format = serde_json::Map::new();
            format.insert("type".to_string(), json!("json_schema"));
            format.insert(
                "name".to_string(),
                schema_obj
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| json!("response")),
            );
            format.insert(
                "schema".to_string(),
                schema_obj
                    .get("schema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object"})),
            );
            format.insert(
                "strict".to_string(),
                schema_obj
                    .get("strict")
                    .cloned()
                    .unwrap_or(Value::Bool(true)),
            );
            if let Some(desc) = schema_obj.get("description") {
                format.insert("description".to_string(), desc.clone());
            }
            Value::Object(format)
        }
        Some(kind) => json!({ "type": kind }),
        None => return value.clone(),
    };
    json!({ "format": format })
}

pub use sse::*;
