//! OpenAI Chat Completions API adapter.
//!
//! Implements streaming via SSE with `chat.completion.chunk` objects.

#![allow(unused_imports)]
#[path = "../chat_completions_types.rs"]
pub(crate) mod types;
use types::*;
pub mod stream;

use crate::inference::anthropic_reasoning::{self, ThinkingStreamState};
use crate::inference::cloud::openai_compatible;
use crate::inference::cloud::spawn_sse_parser;
use crate::inference::cloud::{
    ProviderChunk, ProviderFinishReason, ProviderUsage, adapt_provider_stream,
};
use crate::inference::openrouter_reasoning::{self, ReasoningDetailsStreamState};
use crate::inference::{
    ContentBlock, CredentialStore, ImageSource, InferenceError, InferenceRequest, InferenceStream,
    OMITTED_VIDEO_NOTICE, Role, ToolChoice,
};
use reqwest::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

pub use crate::inference::cloud::openai_compatible::list_models;
use crate::inference::cloud::openai_compatible::resolve_api_key;

pub async fn stream(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    request: InferenceRequest,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<InferenceStream, InferenceError> {
    let api_key = resolve_api_key(credentials, credential_provider)?;
    let credential_provider_label = credential_provider.unwrap_or("openai-compatible");
    let is_openrouter_route = credential_provider
        .map(|provider| is_openrouter_route(base_url, provider))
        .unwrap_or(false);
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

    Ok(stream_response(response, request.model.name.clone()).await)
}

/// Parse the shared OpenAI streaming protocol, including incremental tool calls and trailing usage.
pub async fn stream_response(response: reqwest::Response, model: String) -> InferenceStream {
    let mut parse_state = StreamParseState {
        started: false,
        gemini: is_gemini_model(&model),
        anthropic: anthropic_reasoning::is_anthropic_model(&model),
        ..Default::default()
    };
    let provider_rx = spawn_sse_parser(response, move |event_type, data| {
        parse_sse_event_with_state(event_type, data, &mut parse_state)
    })
    .await;
    adapt_provider_stream(model, provider_rx)
}

/// Serialize the typed request body and overlay the model catalog's
/// `request_config` extras at the top level (config keys win). On OpenRouter
/// routes, raw `thinking` extras are translated to OpenRouter's portable
/// `reasoning` object instead of forwarded verbatim.
pub fn merged_request_body(
    request: &InferenceRequest,
    is_openrouter_route: bool,
) -> Result<Value, InferenceError> {
    merged_request_body_with_reasoning(request, is_openrouter_route, is_openrouter_route, false)
}

pub fn merged_paid_request_body(request: &InferenceRequest) -> Result<Value, InferenceError> {
    merged_request_body_with_reasoning(request, false, true, true)
}

pub fn merged_request_body_with_reasoning(
    request: &InferenceRequest,
    is_openrouter_route: bool,
    allow_openrouter_reasoning: bool,
    carry_cache_marks: bool,
) -> Result<Value, InferenceError> {
    for message in &request.messages {
        let details = openrouter_reasoning::history_details(&message.content);
        if !details.is_empty() && !anthropic_reasoning::history_blocks(&message.content).is_empty()
        {
            return Err(InferenceError::InvalidRequest(
                "Mixed native and OpenRouter reasoning history is not supported".into(),
            ));
        }
        if !details.is_empty() && message.role != Role::Assistant {
            return Err(InferenceError::InvalidRequest(
                "OpenRouter reasoning history requires an assistant message".into(),
            ));
        }
        openrouter_reasoning::validate_history(&message.content)?;
    }
    if anthropic_reasoning::is_anthropic_model(&request.model.name) {
        for message in &request.messages {
            for block in anthropic_reasoning::history_blocks(&message.content) {
                if is_openrouter_route {
                    return Err(InferenceError::InvalidRequest("Signed Anthropic thinking replay through OpenRouter is not supported; retain the native Anthropic or Proxy Credits route".into()));
                }
                if message.role != Role::Assistant {
                    return Err(InferenceError::InvalidRequest(
                        "Anthropic thinking history requires an assistant message".into(),
                    ));
                }
                anthropic_reasoning::validate_block(&block, true)?;
            }
        }
    }
    let typed = build_request_with_reasoning(
        request,
        is_openrouter_route,
        allow_openrouter_reasoning,
        carry_cache_marks,
    );
    let mut body = serde_json::to_value(typed)
        .map_err(|e| InferenceError::StreamParse(format!("serialize request body: {e}")))?;
    if let (Some(Value::Object(config)), Some(body_map)) =
        (request.model.request_config.as_ref(), body.as_object_mut())
    {
        for (key, value) in config {
            if is_openrouter_route && key == "thinking" {
                if thinking_extra_wants_reasoning(value) && !body_map.contains_key("reasoning") {
                    let effort = config
                        .get("reasoning_effort")
                        .and_then(Value::as_str)
                        .or(request.reasoning_effort.as_deref())
                        .unwrap_or("medium");
                    body_map.insert(
                        "reasoning".to_string(),
                        serde_json::json!({ "enabled": true, "effort": effort }),
                    );
                }
                continue;
            }
            body_map.insert(key.clone(), value.clone());
        }
    }
    Ok(body)
}

/// Whether a `request_config` `thinking` extra asks for reasoning to be on.
pub fn thinking_extra_wants_reasoning(value: &Value) -> bool {
    match value {
        Value::Bool(enabled) => *enabled,
        Value::Object(map) => {
            if let Some(kind) = map.get("type").and_then(Value::as_str) {
                return !kind.eq_ignore_ascii_case("disabled");
            }
            map.get("enabled").and_then(Value::as_bool).unwrap_or(true)
        }
        _ => true,
    }
}

pub fn is_openrouter_route(base_url: Option<&str>, credential_provider: &str) -> bool {
    credential_provider.eq_ignore_ascii_case("openrouter")
        || base_url
            .map(|url| url.to_ascii_lowercase().contains("openrouter.ai"))
            .unwrap_or(false)
}

/// Restrict Google replay metadata to Gemini routes, including paid model ids.
pub fn is_gemini_model(model: &str) -> bool {
    let model = model.strip_prefix("proxy-credits:").unwrap_or(model);
    let model = model
        .strip_prefix("google/")
        .or_else(|| model.strip_prefix("gemini/"))
        .unwrap_or(model);
    model
        .strip_prefix("models/")
        .unwrap_or(model)
        .starts_with("gemini-")
}

pub fn targets_gemini(request: &InferenceRequest) -> bool {
    is_gemini_model(&request.model.name)
        || request
            .model
            .proxy_credits_model
            .as_ref()
            .is_some_and(|paid| {
                is_gemini_model(&paid.api_model_id) || is_gemini_model(&paid.stripe_model_id)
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

pub(crate) fn image_source_to_openai_part(
    source: &ImageSource,
    allow_video: bool,
    openrouter_video: bool,
) -> OpenAIContentPart {
    if source.is_video() {
        if !allow_video {
            return OpenAIContentPart::Text {
                text: OMITTED_VIDEO_NOTICE.to_string(),
                cache_control: None,
            };
        }
        if openrouter_video {
            return OpenAIContentPart::VideoUrl {
                video_url: OpenAIImageUrl {
                    url: source.to_url_string(),
                },
            };
        }
    }
    OpenAIContentPart::ImageUrl {
        image_url: OpenAIImageUrl {
            url: source.to_url_string(),
        },
    }
}

pub(crate) fn build_request_with_reasoning(
    request: &InferenceRequest,
    is_openrouter_route: bool,
    allow_openrouter_reasoning: bool,
    carry_cache_marks: bool,
) -> OpenAIRequest {
    let mut messages: Vec<OpenAIMessage> = Vec::new();
    let allow_video = targets_gemini(request);
    let openrouter_video = is_openrouter_route && allow_video;
    // The caller's prompt-cache marks mean something only to Anthropic models.
    let carry_cache_marks =
        carry_cache_marks && anthropic_reasoning::is_anthropic_model(&request.model.name);

    // Kimi-class chat models require every `tool` message to carry a resolvable name.
    let mut tool_name_by_id: HashMap<&str, String> = HashMap::new();
    for msg in &request.messages {
        if msg.role != Role::Assistant {
            continue;
        }
        for block in &msg.content {
            if let ContentBlock::ToolUse { id, name, .. } = block {
                tool_name_by_id.insert(id.as_str(), non_empty_tool_name(name));
            }
        }
    }

    // Add system message if present
    if let Some(system) = &request.system {
        messages.push(OpenAIMessage {
            role: "system".into(),
            content: Some(OpenAIContent::Text(system.clone())),
            ..Default::default()
        });
    }

    // Add conversation messages
    let mut pending_tool_images: Vec<OpenAIContentPart> = Vec::new();
    for msg in &request.messages {
        let role = match msg.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::System => "system",
        };

        let tool_results = msg
            .content
            .iter()
            .filter_map(|block| {
                if let ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                    cache_control,
                    ..
                } = block
                {
                    Some((tool_use_id, content, cache_control))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        if !tool_results.is_empty() {
            for (tool_use_id, content, cache_control) in tool_results {
                // Party compositions legitimately carry unpaired tool results
                // (obligation receipts like `share_to_party:1`), so an orphan
                // is named, never dropped: paired results take the assistant
                // call's name, unpaired ones derive it from the id's prefix.
                let resolved_name = tool_name_by_id
                    .get(tool_use_id.as_str())
                    .cloned()
                    .or_else(|| {
                        tool_use_id
                            .split_once(':')
                            .map(|(prefix, _)| prefix.trim())
                            .filter(|prefix| !prefix.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "unnamed_tool".to_string());
                messages.push(OpenAIMessage {
                    role: "tool".into(),
                    name: Some(resolved_name),
                    content: Some(OpenAIContent::Text(content.clone())),
                    tool_call_id: Some(tool_use_id.clone()),
                    cache_control: cache_control.clone().filter(|_| carry_cache_marks),
                    ..Default::default()
                });
            }
            for block in &msg.content {
                match block {
                    ContentBlock::Image { source } => pending_tool_images.push(
                        image_source_to_openai_part(source, allow_video, openrouter_video),
                    ),
                    ContentBlock::Text {
                        text,
                        cache_control,
                    } => {
                        pending_tool_images.push(OpenAIContentPart::Text {
                            text: text.clone(),
                            cache_control: cache_control.clone().filter(|_| carry_cache_marks),
                        });
                    }
                    _ => {}
                }
            }
            continue;
        }
        if !pending_tool_images.is_empty() {
            messages.push(OpenAIMessage {
                role: "user".into(),
                content: Some(OpenAIContent::Parts(std::mem::take(
                    &mut pending_tool_images,
                ))),
                ..Default::default()
            });
        }

        let tool_calls: Option<Vec<OpenAIToolCall>> = (msg.role == Role::Assistant)
            .then(|| {
                msg.content
                    .iter()
                    .filter_map(|block| {
                        let ContentBlock::ToolUse {
                            id,
                            name,
                            input,
                            provider_metadata,
                        } = block
                        else {
                            return None;
                        };
                        Some(OpenAIToolCall {
                            id: id.clone(),
                            r#type: "function".into(),
                            extra_content: google_tool_extra_content(
                                &request.model.name,
                                provider_metadata.as_ref(),
                            ),
                            function: OpenAIFunctionCall {
                                name: non_empty_tool_name(name),
                                arguments: serde_json::to_string(input).unwrap_or_default(),
                            },
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|calls| !calls.is_empty());

        let parts: Vec<OpenAIContentPart> = msg
            .content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::Text {
                    text,
                    cache_control,
                } => Some(OpenAIContentPart::Text {
                    text: text.clone(),
                    cache_control: cache_control.clone().filter(|_| carry_cache_marks),
                }),
                ContentBlock::Image { source } => Some(image_source_to_openai_part(
                    source,
                    allow_video,
                    openrouter_video,
                )),
                _ => None,
            })
            .collect();
        let content: Option<OpenAIContent> = match parts.as_slice() {
            [] => None,
            [
                OpenAIContentPart::Text {
                    text,
                    cache_control: None,
                },
            ] => Some(OpenAIContent::Text(text.clone())),
            _ => Some(OpenAIContent::Parts(parts)),
        };

        let thinking = if msg.role == Role::Assistant
            && anthropic_reasoning::is_anthropic_model(&request.model.name)
        {
            anthropic_reasoning::history_blocks(&msg.content)
        } else {
            Vec::new()
        };
        let extra_content =
            (!thinking.is_empty()).then(|| serde_json::json!({"anthropic":{"thinking":thinking}}));
        let details = if msg.role == Role::Assistant && allow_openrouter_reasoning {
            openrouter_reasoning::history_details(&msg.content)
        } else {
            Vec::new()
        };
        let reasoning_details = (!details.is_empty()).then_some(details);
        let has_provider_reasoning = msg.content.iter().any(|b| {
            matches!(b, ContentBlock::ProviderReasoning { .. }) && !b.is_local_engine_state()
        });
        let deepseek_tool = (request.reasoning == Some(true) || request.reasoning_effort.is_some())
            && tool_calls.is_some()
            && request.model.name.to_ascii_lowercase().contains("deepseek");
        let reasoning_content = (msg.role == Role::Assistant && !has_provider_reasoning)
            .then(|| {
                msg.reasoning_content
                    .as_ref()
                    .filter(|t| !t.is_empty())
                    .cloned()
                    .or_else(|| deepseek_tool.then(String::new))
            })
            .flatten();
        let has_extra =
            extra_content.is_some() || reasoning_details.is_some() || reasoning_content.is_some();
        let content = content.or_else(|| has_extra.then_some(OpenAIContent::Null));

        messages.push(OpenAIMessage {
            role: role.into(),
            name: msg.name.clone(),
            reasoning_content,
            reasoning_details,
            extra_content,
            content,
            tool_calls,
            ..Default::default()
        });
    }
    if !pending_tool_images.is_empty() {
        messages.push(OpenAIMessage {
            role: "user".into(),
            content: Some(OpenAIContent::Parts(pending_tool_images)),
            ..Default::default()
        });
    }

    let gemini = targets_gemini(request);
    let tools: Option<Vec<OpenAITool>> = request.core_tools.as_ref().map(|tools| {
        tools
            .iter()
            .map(|t| {
                let mut parameters =
                    crate::inference::cloud::messages::flatten_root_schema_unions(&t.input_schema);
                if gemini {
                    crate::inference::cloud::generate_content::sanitize_gemini_schema(
                        &mut parameters,
                    );
                }
                OpenAITool {
                    r#type: "function".into(),
                    function: OpenAIFunction {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        parameters,
                    },
                }
            })
            .collect()
    });

    let tool_choice = request.tool_choice.as_ref().map(|tc| match tc {
        ToolChoice::Auto => OpenAIToolChoice::String("auto".into()),
        ToolChoice::Required => OpenAIToolChoice::String("required".into()),
        ToolChoice::None => OpenAIToolChoice::String("none".into()),
        ToolChoice::Tool { name } => OpenAIToolChoice::Object {
            r#type: "function".into(),
            function: OpenAIToolChoiceFunction { name: name.clone() },
        },
    });

    let logit_bias: Option<HashMap<String, f64>> = request
        .logit_bias
        .as_ref()
        .map(|bias| bias.iter().map(|(k, v)| (k.to_string(), *v)).collect());

    let response_format = request.response_format.as_ref().map(|schema| {
        serde_json::json!({
            "type": "json_schema",
            "json_schema": {
                "name": "response",
                "schema": schema
            }
        })
    });

    OpenAIRequest {
        model: request.model.name.clone(),
        messages,
        max_tokens: request.max_tokens,
        temperature: request.temperature,
        top_p: request.top_p,
        frequency_penalty: request.frequency_penalty,
        presence_penalty: request.presence_penalty,
        stop: request.stop_sequences.clone(),
        seed: request.seed.map(|s| s as i64),
        n: request.n,
        logit_bias,
        logprobs: request.top_logprobs.map(|_| true),
        top_logprobs: request.top_logprobs,
        response_format,
        tools,
        tool_choice,
        stream: true,
        stream_options: Some(OpenAIStreamOptions {
            include_usage: true,
        }),
        reasoning: (is_openrouter_route && request.reasoning == Some(true)).then(|| {
            serde_json::json!({
                "enabled": true,
                "effort": request.reasoning_effort.as_deref().unwrap_or("medium"),
            })
        }),
        provider: is_openrouter_route.then_some(OpenRouterProviderPreferences {
            data_collection: "deny",
            zdr: true,
            require_parameters: true,
        }),
    }
}

pub(crate) use stream::*;
