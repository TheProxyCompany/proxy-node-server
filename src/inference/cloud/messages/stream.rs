#![allow(unused_imports)]
use super::*;

#[derive(Default)]
pub(crate) struct AnthropicStreamState {
    pub(crate) thinking: crate::inference::anthropic_reasoning::ThinkingStreamState,
    pub(crate) reasoning_indices: std::collections::HashSet<u64>,
    pub(crate) tool_ids_by_index: HashMap<u64, String>,
    pub(crate) usage: ProviderUsage,
}

/// Parse Anthropic SSE event into provider chunks.
pub(crate) fn parse_sse_event(
    event_type: &str,
    data: &str,
    state: &mut AnthropicStreamState,
) -> Vec<Result<ProviderChunk, InferenceError>> {
    let mut events = Vec::new();

    // Handle [DONE] or empty data
    if data == "[DONE]" || data.is_empty() {
        return events;
    }

    let json: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return vec![Err(InferenceError::StreamParse(e.to_string()))],
    };

    // Check for error events
    if event_type == "error" || json["type"].as_str() == Some("error") {
        let error_type = json["error"]["type"]
            .as_str()
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("error"))
            .map(str::to_string);
        let message = json["error"]["message"]
            .as_str()
            .unwrap_or("Unknown error")
            .to_string();
        if json["usage"]["billed_cost_usd"].is_number() {
            merge_usage(&mut state.usage, json.get("usage"));
            events.push(Ok(ProviderChunk::Usage(normalized_usage(&state.usage))));
        }
        events.push(Ok(ProviderChunk::Error {
            error_type,
            message,
        }));
        return events;
    }

    let event_type_from_json = json["type"].as_str().unwrap_or(event_type);

    match event_type_from_json {
        "content_block_start" => {
            let content_block = &json["content_block"];
            let Some(block_type) = content_block["type"].as_str() else {
                return events;
            };

            if matches!(block_type, "thinking" | "redacted_thinking") {
                let index = json["index"].as_u64().unwrap_or(0);
                state.reasoning_indices.insert(index);
                return match state.thinking.ingest(content_block) {
                    Ok(chunks) => chunks.into_iter().map(Ok).collect(),
                    Err(error) => vec![Err(error)],
                };
            }
            if block_type == "tool_use" {
                let Some(id) = content_block["id"].as_str().map(|v| v.to_string()) else {
                    return events;
                };
                let Some(name) = content_block["name"].as_str().map(|v| v.to_string()) else {
                    return events;
                };
                let index = json["index"].as_u64().unwrap_or(0);
                state.tool_ids_by_index.insert(index, id.clone());
                events.push(Ok(ProviderChunk::ToolCallStart {
                    id,
                    name,
                    metadata: None,
                }));
            }
        }

        "content_block_delta" => {
            let delta = &json["delta"];
            let Some(delta_type) = delta["type"].as_str() else {
                return events;
            };

            if state
                .reasoning_indices
                .contains(&json["index"].as_u64().unwrap_or(0))
            {
                return match state.thinking.ingest(delta) {
                    Ok(chunks) => chunks.into_iter().map(Ok).collect(),
                    Err(error) => vec![Err(error)],
                };
            }
            match delta_type {
                "text_delta" => {
                    if let Some(text) = delta["text"].as_str() {
                        events.push(Ok(ProviderChunk::TextDelta(text.to_string())));
                    }
                }
                "input_json_delta" => {
                    let Some(partial_json) = delta["partial_json"].as_str().map(|v| v.to_string())
                    else {
                        return events;
                    };
                    let index = json["index"].as_u64().unwrap_or(0);
                    let id = state
                        .tool_ids_by_index
                        .get(&index)
                        .cloned()
                        .unwrap_or_else(|| format!("tool_{}", index));
                    events.push(Ok(ProviderChunk::ToolCallDelta {
                        id,
                        input_json: partial_json,
                    }));
                }
                _ => {}
            }
        }

        "content_block_stop" => {
            let index = json["index"].as_u64().unwrap_or(0);
            if state.reasoning_indices.remove(&index) {
                return match state.thinking.finish() {
                    Ok(chunks) => chunks.into_iter().map(Ok).collect(),
                    Err(error) => vec![Err(error)],
                };
            }
            if let Some(id) = state.tool_ids_by_index.remove(&index) {
                events.push(Ok(ProviderChunk::ToolCallEnd { id }));
            }
        }

        "message_delta" => {
            let delta = &json["delta"];
            merge_usage(&mut state.usage, json.get("usage"));

            let Some(stop_reason) = delta["stop_reason"].as_str() else {
                return events;
            };
            let finish_reason = match stop_reason {
                "end_turn" | "stop" => ProviderFinishReason::Stop,
                "max_tokens" => ProviderFinishReason::Length,
                "tool_use" => ProviderFinishReason::ToolUse,
                "content_filter" => ProviderFinishReason::ContentFilter,
                _ => ProviderFinishReason::Stop,
            };

            events.push(Ok(ProviderChunk::Done {
                usage: normalized_usage(&state.usage),
                finish_reason,
            }));
        }

        "message_start" => {
            merge_usage(
                &mut state.usage,
                json.get("message").and_then(|message| message.get("usage")),
            );
            merge_usage(&mut state.usage, json.get("usage"));
            events.push(Ok(ProviderChunk::Started));
        }

        "message_stop" if json["usage"]["billed_cost_usd"].is_number() => {
            merge_usage(&mut state.usage, json.get("usage"));
            events.push(Ok(ProviderChunk::Done {
                usage: normalized_usage(&state.usage),
                finish_reason: ProviderFinishReason::Stop,
            }));
        }

        _ => {}
    }

    events
}

/// Anthropic reports `input_tokens` exclusive of cache reads, while the
/// downstream cost split (`uncached = input - cache_read`) assumes the OpenAI
/// convention where prompt tokens include cache hits. Normalize at the
/// terminal so cached Anthropic turns aren't undercounted.
pub(crate) fn normalized_usage(usage: &ProviderUsage) -> ProviderUsage {
    let mut usage = usage.clone();
    usage.input_tokens = usage
        .input_tokens
        .saturating_add(usage.cache_read_input_tokens);
    usage.total_tokens = Some(usage.input_tokens.saturating_add(usage.output_tokens));
    usage
}

pub(crate) fn merge_usage(current: &mut ProviderUsage, usage: Option<&Value>) {
    let Some(usage) = usage else {
        return;
    };

    current.input_tokens = usage["input_tokens"]
        .as_u64()
        .unwrap_or(current.input_tokens);
    if let (Some(id), Some(cost)) = (
        usage["request_id"].as_str(),
        usage["billed_cost_usd"].as_f64(),
    ) {
        current.request_id = Some(id.to_owned());
        current.billed_cost_usd = Some(cost);
    }
    current.output_tokens = usage["output_tokens"]
        .as_u64()
        .unwrap_or(current.output_tokens);
    current.total_tokens = Some(
        usage["input_tokens"]
            .as_u64()
            .unwrap_or(current.input_tokens)
            .saturating_add(
                usage["output_tokens"]
                    .as_u64()
                    .unwrap_or(current.output_tokens),
            ),
    );
    current.cache_creation_input_tokens = usage["cache_creation_input_tokens"]
        .as_u64()
        .unwrap_or(current.cache_creation_input_tokens);
    current.cache_read_input_tokens = usage["cache_read_input_tokens"]
        .as_u64()
        .unwrap_or(current.cache_read_input_tokens);
}

// Anthropic API types

#[derive(Serialize)]
pub(crate) struct AnthropicSystemBlock {
    #[serde(rename = "type")]
    pub(crate) block_type: &'static str,
    pub(crate) text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cache_control: Option<Value>,
}

#[derive(Serialize)]
pub(crate) struct AnthropicRequest {
    pub(crate) model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cache_control: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) thinking: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output_config: Option<Value>,
    pub(crate) messages: Vec<AnthropicMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) system: Option<Vec<AnthropicSystemBlock>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) top_p: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) top_k: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stop_sequences: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tools: Option<Vec<AnthropicTool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool_choice: Option<AnthropicToolChoice>,
    pub(crate) stream: bool,
}

#[derive(Serialize)]
pub(crate) struct AnthropicMessage {
    pub(crate) role: String,
    pub(crate) content: Vec<AnthropicContent>,
}

impl AnthropicMessage {
    pub(crate) fn set_last_cache_control(&mut self, cc: Value) -> bool {
        for block in self.content.iter_mut().rev() {
            if block.set_cache_control(cc.clone()) {
                return true;
            }
        }
        false
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AnthropicContent {
    Thinking {
        thinking: String,
        signature: String,
    },
    RedactedThinking {
        data: String,
    },
    Text {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    Image {
        source: AnthropicImageSource,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    ToolUse {
        id: String,
        name: String,
        input: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    ToolResult {
        tool_use_id: String,
        content: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        is_error: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
}

impl AnthropicContent {
    pub(crate) fn set_cache_control(&mut self, cc: Value) -> bool {
        match self {
            AnthropicContent::Thinking { .. } | AnthropicContent::RedactedThinking { .. } => false,
            AnthropicContent::Text { cache_control, .. }
            | AnthropicContent::Image { cache_control, .. }
            | AnthropicContent::ToolUse { cache_control, .. }
            | AnthropicContent::ToolResult { cache_control, .. } => {
                *cache_control = Some(cc);
                true
            }
        }
    }
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AnthropicImageSource {
    Base64 { media_type: String, data: String },
    Url { url: String },
}

#[derive(Serialize)]
pub(crate) struct AnthropicTool {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cache_control: Option<Value>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AnthropicToolChoice {
    Auto,
    Any,
    #[serde(rename = "none")]
    None,
    Tool {
        name: String,
    },
}
