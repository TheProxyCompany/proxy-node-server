use super::stream::{
    AnthropicContent, AnthropicImageSource, AnthropicMessage, AnthropicRequest,
    AnthropicSystemBlock, AnthropicTool, AnthropicToolChoice,
};
use crate::inference::{
    ContentBlock, ImageSource, InferenceError, InferenceRequest, OMITTED_VIDEO_NOTICE, Role,
    ToolChoice,
};
use serde_json::Value;

pub(crate) fn validated_request(
    request: &InferenceRequest,
) -> Result<AnthropicRequest, InferenceError> {
    crate::inference::reject_native_responses_items(&request.messages, "Anthropic Messages")
        .map_err(InferenceError::InvalidRequest)?;
    for message in &request.messages {
        for block in crate::inference::anthropic_reasoning::history_blocks(&message.content) {
            crate::inference::anthropic_reasoning::validate_block(&block, true)?;
        }
    }
    Ok(build_request(request))
}

/// Build Anthropic API request body.
///
/// Uses supported params, ignores the rest (orchard-specific features).
pub fn default_anthropic_max_tokens(_model_name: &str, thinking: Option<&Value>) -> u32 {
    default_anthropic_max_tokens_with_capabilities(None, thinking)
}

pub fn default_anthropic_max_tokens_with_capabilities(
    capabilities: Option<&Value>,
    thinking: Option<&Value>,
) -> u32 {
    let base: u32 = capabilities
        .and_then(|c| {
            c.get("max_output_tokens")
                .or_else(|| c.get("max_completion_tokens"))
                .and_then(|v| v.as_u64())
        })
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or(64_000);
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
                    ContentBlock::ResponsesItem { .. } => return None,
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
    let max_tokens = Some(request.max_tokens.unwrap_or_else(|| {
        default_anthropic_max_tokens_with_capabilities(
            request.model.capabilities.as_ref(),
            thinking.as_ref(),
        )
    }));

    AnthropicRequest {
        model: request.model.name.clone(),
        cache_control: default_mark,
        messages,
        system: (!system_blocks.is_empty()).then_some(system_blocks),
        max_tokens,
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
        tools,
        tool_choice,
        stream: true,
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
