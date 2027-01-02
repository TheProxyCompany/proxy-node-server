use super::metadata::{google_extra_content, targets_xai};
use super::types::*;
use super::{non_empty_tool_name, targets_gemini};
use crate::inference::anthropic_reasoning;
use crate::inference::openrouter_reasoning;
use crate::inference::{
    ContentBlock, ImageSource, InferenceError, InferenceRequest, OMITTED_VIDEO_NOTICE, Role,
    ToolChoice,
};
use serde_json::Value;
use std::collections::HashMap;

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
    is_paid_route: bool,
) -> Result<Value, InferenceError> {
    crate::inference::reject_native_responses_items(&request.messages, "Chat Completions")
        .map_err(InferenceError::InvalidRequest)?;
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
    if anthropic_reasoning::is_anthropic_model_id(&request.model) {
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
        is_paid_route,
    );
    let mut body = serde_json::to_value(typed)
        .map_err(|e| InferenceError::StreamParse(format!("serialize request body: {e}")))?;
    if let (Some(Value::Object(config)), Some(body_map)) =
        (request.model.request_config.as_ref(), body.as_object_mut())
    {
        for (key, value) in config {
            if key == "messages" || is_catalog_metadata_key(key) {
                continue;
            }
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

/// Proxy-internal `model_catalog.request_config` keys that must never be overlaid onto
/// upstream provider HTTP JSON request bodies.
fn is_catalog_metadata_key(key: &str) -> bool {
    key.starts_with("pricing_per_")
        || key.starts_with("audio_pricing_")
        || matches!(
            key,
            "rollover_policy"
                | "pricing_tiers"
                | "price_per_image_usd"
                | "price_per_minute_usd"
                | "price_per_1k_chars"
                | "image_video_pricing_input"
                | "vertex_location"
        )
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

fn resolved_tool_name(
    name: Option<&str>,
    tool_use_id: &str,
    tool_name_by_id: &HashMap<&str, String>,
    is_paid_route: bool,
) -> Option<String> {
    if let Some(name) = name {
        return Some(name.to_owned());
    }
    if let Some(name) = tool_name_by_id.get(tool_use_id) {
        return Some(name.clone());
    }
    if is_paid_route {
        return None;
    }
    let prefix = tool_use_id
        .split_once(':')
        .map_or("", |(name, _)| name.trim());
    Some(non_empty_tool_name(
        prefix.strip_prefix("functions.").unwrap_or(prefix),
    ))
}

pub(crate) fn build_request_with_reasoning(
    request: &InferenceRequest,
    is_openrouter_route: bool,
    allow_openrouter_reasoning: bool,
    is_paid_route: bool,
) -> OpenAIRequest {
    let xai = !is_openrouter_route && !is_paid_route && targets_xai(request);
    let mut messages: Vec<OpenAIMessage> = Vec::new();
    let gemini = targets_gemini(request);
    let openrouter_video = is_openrouter_route && gemini;
    // The caller's prompt-cache marks mean something only to Anthropic models.
    let carry_cache_marks =
        is_paid_route && anthropic_reasoning::is_anthropic_model_id(&request.model);

    // Kimi-class chat models require every `tool` message to carry a resolvable name.
    let mut tool_name_by_id: HashMap<&str, String> = HashMap::new();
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
        let name = msg.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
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
                messages.push(OpenAIMessage {
                    role: "tool".into(),
                    name: if xai {
                        None
                    } else {
                        resolved_tool_name(
                            name,
                            tool_use_id,
                            &tool_name_by_id,
                            is_paid_route,
                        )
                    },
                    content: Some(OpenAIContent::Text(content.clone())),
                    tool_call_id: Some(tool_use_id.clone()),
                    cache_control: cache_control.clone().filter(|_| carry_cache_marks),
                    ..Default::default()
                });
            }
            for block in &msg.content {
                match block {
                    ContentBlock::Image { source } => pending_tool_images.push(
                        image_source_to_openai_part(source, gemini, openrouter_video),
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
                        let name = non_empty_tool_name(name);
                        if !xai {
                            tool_name_by_id.insert(id, name.clone());
                        }
                        Some(OpenAIToolCall {
                            id: id.clone(),
                            r#type: "function".into(),
                            extra_content: gemini
                                .then(|| google_extra_content(provider_metadata.as_ref()))
                                .flatten(),
                            function: OpenAIFunctionCall {
                                name,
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
                    gemini,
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
            && anthropic_reasoning::is_anthropic_model_id(&request.model)
        {
            anthropic_reasoning::history_blocks(&msg.content)
        } else {
            Vec::new()
        };
        let extra_content = if gemini && msg.role == Role::Assistant {
            msg.content.iter().rev().find_map(|b| match b {
                ContentBlock::ProviderReasoning { provider, block } if provider == "google" => {
                    google_extra_content(Some(block))
                }
                _ => None,
            })
        } else {
            (!thinking.is_empty()).then(|| serde_json::json!({"anthropic":{"thinking":thinking}}))
        };
        let details = if msg.role == Role::Assistant && allow_openrouter_reasoning {
            openrouter_reasoning::history_details(&msg.content)
        } else {
            Vec::new()
        };
        let reasoning_details = (!details.is_empty()).then_some(details);
        let has_provider_reasoning = msg.content.iter().any(|b| {
            matches!(b, ContentBlock::ProviderReasoning { .. }) && !b.is_local_engine_state()
        });
        let is_deepseek_provider = request
            .model
            .auth_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("deepseek"))
            || request
                .model
                .name
                .trim()
                .strip_prefix("proxy-credits:")
                .unwrap_or(request.model.name.trim())
                .to_ascii_lowercase()
                .starts_with("deepseek/")
            || request
                .model
                .capabilities
                .as_ref()
                .and_then(|c| c.get("requires_reasoning_content_on_tool_calls"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let deepseek_tool = (request.reasoning == Some(true) || request.reasoning_effort.is_some())
            && tool_calls.is_some()
            && is_deepseek_provider;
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
            name: name
                .filter(|_| !xai || msg.role == Role::User)
                .map(str::to_owned),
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
                        strict: if gemini {
                            None
                        } else {
                            request
                                .native_responses
                                .as_deref()
                                .and_then(|n| n.tool_registry.strict_for_provider_name(&t.name))
                        },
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

    let response_format = request
        .response_format
        .as_ref()
        .and_then(super::chat_response_format);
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
