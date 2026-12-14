#![allow(unused_imports)]
use super::*;

/// Per-stream parser state; `pending_finish` defers `Done` until the trailing usage chunk or `[DONE]`.
#[derive(Default)]
pub(crate) struct StreamParseState {
    pub(crate) started: bool,
    pub(crate) gemini: bool,
    pub(crate) anthropic: bool,
    pub(crate) thinking: ThinkingStreamState,
    pub(crate) openrouter_reasoning: ReasoningDetailsStreamState,
    pub(crate) tool_ids_by_index: HashMap<u64, String>,
    pub(crate) usage: ProviderUsage,
    pub(crate) pending_finish: Option<ProviderFinishReason>,
}

pub(crate) fn finish_reasoning_streams(
    state: &mut StreamParseState,
    events: &mut Vec<Result<ProviderChunk, InferenceError>>,
) -> Result<(), InferenceError> {
    events.extend(state.openrouter_reasoning.finish().into_iter().map(Ok));
    if state.anthropic {
        events.extend(state.thinking.finish()?.into_iter().map(Ok));
    }
    Ok(())
}

pub(crate) fn extract_reasoning_text(delta: &Value) -> Option<String> {
    delta["reasoning_content"]
        .as_str()
        .filter(|text| !text.is_empty())
        .or_else(|| delta["reasoning"].as_str().filter(|text| !text.is_empty()))
        .map(str::to_string)
        .or_else(|| {
            delta["reasoning_details"].as_array().map(|details| {
                details
                    .iter()
                    .filter_map(|detail| {
                        detail["text"]
                            .as_str()
                            .or_else(|| detail["summary"].as_str())
                    })
                    .collect::<String>()
            })
        })
        .filter(|text| !text.is_empty())
}

pub(crate) fn parse_sse_event_with_state(
    _event_type: &str,
    data: &str,
    state: &mut StreamParseState,
) -> Vec<Result<ProviderChunk, InferenceError>> {
    let mut events = Vec::new();

    if data == "[DONE]" {
        if let Err(error) = finish_reasoning_streams(state, &mut events) {
            return vec![Err(error)];
        }
        if let Some(finish_reason) = state.pending_finish.take() {
            events.push(Ok(ProviderChunk::Done {
                usage: state.usage.clone(),
                finish_reason,
            }));
        }
        return events;
    }

    let json: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return vec![Err(InferenceError::StreamParse(e.to_string()))],
    };

    if let Some(error) = json.get("error") {
        let raw = error["message"].as_str().unwrap_or("Unknown error");
        let code = error
            .get("code")
            .and_then(crate::inference::error::specific_error_code);
        let error_type = code.clone().or_else(|| {
            error
                .get("type")
                .and_then(crate::inference::error::specific_error_code)
        });
        let message = match code.filter(|c| !raw.contains(c.as_str())) {
            Some(c) => format!("{c}: {raw}"),
            None => raw.to_string(),
        };
        events.push(Ok(ProviderChunk::Error {
            error_type,
            message,
        }));
        return events;
    }

    let usage = json.get("usage").filter(|value| value.is_object());
    if let Some(usage) = usage {
        merge_usage(&mut state.usage, usage);
    }
    let choices = match json["choices"].as_array() {
        Some(choices) => choices.as_slice(),
        None if state.pending_finish.is_some() && usage.is_some() => &[],
        None => return events,
    };
    let Some(choice) = choices.first() else {
        if let Err(error) = finish_reasoning_streams(state, &mut events) {
            return vec![Err(error)];
        }
        if usage.is_some() {
            events.push(Ok(ProviderChunk::Done {
                usage: state.usage.clone(),
                finish_reason: state
                    .pending_finish
                    .take()
                    .unwrap_or(ProviderFinishReason::Stop),
            }));
        }
        return events;
    };

    if !state.started {
        state.started = true;
        events.push(Ok(ProviderChunk::Started));
    }
    let delta = choice
        .get("delta")
        .or_else(|| choice.get("message"))
        .unwrap_or(&Value::Null);
    let anthropic_thinking = delta
        .get("extra_content")
        .and_then(|v| v.get("anthropic"))
        .and_then(|v| v.get("thinking"));

    let details = delta
        .get("reasoning_details")
        .filter(|value| !value.is_null());
    if let Some(details) = details {
        if anthropic_thinking.is_some() {
            return vec![Err(InferenceError::StreamParse(
                "Mixed OpenRouter and native Anthropic reasoning formats".into(),
            ))];
        }
        if state.anthropic {
            match state.thinking.finish() {
                Ok(chunks) => events.extend(chunks.into_iter().map(Ok)),
                Err(error) => return vec![Err(error)],
            }
        }
        match state.openrouter_reasoning.ingest(details) {
            Ok(chunks) => events.extend(chunks.into_iter().map(Ok)),
            Err(error) => return vec![Err(error)],
        }
        if let Some(text) = extract_reasoning_text(delta) {
            events.push(Ok(ProviderChunk::ReasoningDelta(text)));
        }
    }
    if delta["content"]
        .as_str()
        .is_some_and(|text| !text.is_empty())
        || delta["tool_calls"]
            .as_array()
            .is_some_and(|calls| !calls.is_empty())
        || choice["finish_reason"].is_string()
        || anthropic_thinking.is_some()
    {
        events.extend(state.openrouter_reasoning.finish().into_iter().map(Ok));
    }

    if state.anthropic {
        let parsed = if let Some(thinking) = anthropic_thinking {
            state.thinking.ingest(thinking)
        } else if delta["content"].is_string()
            || delta["tool_calls"].is_array()
            || choice["finish_reason"].is_string()
        {
            state.thinking.finish()
        } else {
            Ok(Vec::new())
        };
        match parsed {
            Ok(chunks) => events.extend(chunks.into_iter().map(Ok)),
            Err(error) => return vec![Err(error)],
        }
    }

    if let Some(content) = delta["content"].as_str().filter(|c| !c.is_empty()) {
        events.push(Ok(ProviderChunk::TextDelta(content.to_string())));
    }

    if details.is_none()
        && let Some(reasoning) = extract_reasoning_text(delta)
    {
        tracing::debug!(
            reasoning_len = reasoning.len(),
            "chat completions reasoning delta"
        );
        events.push(Ok(ProviderChunk::ReasoningDelta(reasoning)));
    }

    // Check for tool calls
    if let Some(tool_calls) = delta["tool_calls"].as_array() {
        for tc in tool_calls {
            let index = tc["index"].as_u64().unwrap_or(0);
            let id = tc["id"]
                .as_str()
                .filter(|raw| !raw.is_empty())
                .map(|raw| {
                    let raw = raw.to_string();
                    state.tool_ids_by_index.insert(index, raw.clone());
                    raw
                })
                .or_else(|| state.tool_ids_by_index.get(&index).cloned())
                .unwrap_or_else(|| format!("call_{}", index));

            // A signature may arrive after the name/arguments, in its own
            // delta. The response adapter merges repeated starts by call id
            // without resetting the arguments already received.
            let metadata = state.gemini.then(|| google_tool_metadata(tc)).flatten();
            crate::inference::cloud::generate_content::remember_external_metadata(
                metadata.as_ref(),
            );
            let name = tc["function"]["name"].as_str();
            if name.is_some() || metadata.is_some() {
                events.push(Ok(ProviderChunk::ToolCallStart {
                    id: id.clone(),
                    name: name.unwrap_or_default().to_string(),
                    metadata,
                }));
            }
            if let Some(function) = tc.get("function") {
                // Tool call arguments delta
                let arguments_value = function.get("arguments").or_else(|| tc.get("arguments"));
                if let Some(args) = arguments_value.map(|value| match value {
                    Value::String(raw) => raw.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                }) && !args.is_empty()
                {
                    events.push(Ok(ProviderChunk::ToolCallDelta {
                        id,
                        input_json: args,
                    }));
                }
            }
        }
    }

    // Check for finish_reason last - OpenAI can include tool call deltas in the same chunk
    if let Some(finish_reason_str) = choice["finish_reason"].as_str() {
        let finish_reason = match finish_reason_str {
            "stop" => ProviderFinishReason::Stop,
            "length" => ProviderFinishReason::Length,
            "tool_calls" => ProviderFinishReason::ToolUse,
            _ => ProviderFinishReason::Stop,
        };

        match usage {
            Some(_) => events.push(Ok(ProviderChunk::Done {
                usage: state.usage.clone(),
                finish_reason,
            })),
            // `usage` is null/absent on the finish chunk: real usage follows
            // in a trailing empty-`choices` chunk (or never - flushed at
            // [DONE]). Hold the finish reason until then.
            None => state.pending_finish = Some(finish_reason),
        }
    }

    events
}

fn merge_usage(current: &mut ProviderUsage, usage: &Value) {
    let prompt_details = &usage["prompt_tokens_details"];
    let prev_input = current.input_tokens;
    let prev_output = current.output_tokens;
    current.input_tokens = usage["prompt_tokens"]
        .as_u64()
        .unwrap_or(current.input_tokens);
    current.output_tokens = usage["completion_tokens"]
        .as_u64()
        .unwrap_or(current.output_tokens);
    let counts_changed = current.input_tokens != prev_input || current.output_tokens != prev_output;
    current.reconcile_total_tokens(usage["total_tokens"].as_u64(), counts_changed, 0);
    current.cache_read_input_tokens = prompt_details["cached_tokens"]
        .as_u64()
        .or(current.cache_read_input_tokens);
    current.cache_creation_input_tokens =
        parse_f64_or_u64_value(&prompt_details["cache_creation_input_tokens"])
            .unwrap_or(current.cache_creation_input_tokens);
    current.reasoning_tokens = usage["completion_tokens_details"]["reasoning_tokens"]
        .as_u64()
        .unwrap_or(current.reasoning_tokens);
    current.cost_usd = parse_f64_value(&usage["cost"])
        .or_else(|| usage["cost_details"]["upstream_inference_cost"].as_f64())
        .or(current.cost_usd);
}

pub(crate) fn parse_f64_value(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|raw| raw.parse::<f64>().ok()))
}

pub(crate) fn parse_f64_or_u64_value(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|raw| raw.parse::<u64>().ok()))
        .or_else(|| {
            value
                .as_f64()
                .filter(|raw| !raw.is_sign_negative())
                .map(|raw| raw as u64)
        })
}
