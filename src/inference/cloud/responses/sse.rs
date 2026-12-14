use super::*;

pub fn parse_sse_event(
    event_type: &str,
    data: &str,
    sequence_number: &mut u64,
    metadata: &InferenceStreamMetadataHandle,
) -> Vec<Result<ResponseEvent, InferenceError>> {
    parse_with_wire(event_type, data, sequence_number, metadata, |_| {})
}

pub(super) fn parse_with_wire(
    event_type: &str,
    data: &str,
    sequence_number: &mut u64,
    metadata: &InferenceStreamMetadataHandle,
    prepare_wire: impl FnOnce(&mut Value),
) -> Vec<Result<ResponseEvent, InferenceError>> {
    if data.is_empty() {
        return Vec::new();
    }
    if data == "[DONE]" {
        return vec![Ok(ResponseEvent::Done)];
    }

    let mut json: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return vec![Err(InferenceError::StreamParse(e.to_string()))],
    };

    prepare_wire(&mut json);
    let mut events = Vec::new();
    let type_from_body = json
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(event_type);

    match type_from_body {
        "response.created" => {
            if let Ok(response) = parse_response_snapshot(&json) {
                events.push(Ok(ResponseEvent::ResponseCreated(ResponseCreatedEvent {
                    sequence_number: next_sequence(sequence_number),
                    response,
                })));
            }
        }
        "response.in_progress" => {
            if let Ok(response) = parse_response_snapshot(&json) {
                events.push(Ok(ResponseEvent::ResponseInProgress(
                    ResponseInProgressEvent {
                        sequence_number: next_sequence(sequence_number),
                        response,
                    },
                )));
            }
        }
        "response.completed" => match parse_response_snapshot(&json) {
            Ok(response) => {
                capture_usage_extras(metadata, &json);
                events.push(Ok(ResponseEvent::ResponseCompleted(
                    ResponseCompletedEvent {
                        sequence_number: next_sequence(sequence_number),
                        response,
                    },
                )));
            }
            Err(err) => return vec![Err(err)],
        },
        "response.failed" => {
            match parse_response_snapshot(&json) {
                Ok(response) => {
                    capture_usage_extras(metadata, &json);
                    events.push(Ok(ResponseEvent::ResponseFailed(ResponseFailedEvent {
                        sequence_number: next_sequence(sequence_number),
                        response,
                    })));
                }
                Err(err) => return vec![Err(err)],
            }
            if let Some(error) = json.pointer("/response/error") {
                let error_type = error
                    .get("code")
                    .and_then(crate::inference::error::specific_error_code)
                    .or_else(|| {
                        error
                            .get("type")
                            .and_then(crate::inference::error::specific_error_code)
                    });
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if error_type.is_some() || message.is_some() {
                    events.push(Ok(ResponseEvent::Error(StreamErrorEvent {
                        sequence_number: next_sequence(sequence_number),
                        error: StreamErrorDetail {
                            error_type: error_type.unwrap_or_else(|| "response_failed".to_string()),
                            message: message.unwrap_or("Upstream response failed").to_string(),
                        },
                    })));
                }
            }
        }
        "response.incomplete" => match parse_response_snapshot(&json) {
            Ok(response) => {
                capture_usage_extras(metadata, &json);
                events.push(Ok(ResponseEvent::ResponseIncomplete(
                    ResponseIncompleteEvent {
                        sequence_number: next_sequence(sequence_number),
                        response,
                    },
                )));
            }
            Err(err) => return vec![Err(err)],
        },
        "response.output_item.added" => {
            match (
                parse_u32_field(&json, "output_index"),
                parse_output_item_field(&json, "item"),
            ) {
                (Some(output_index), Ok(item)) => {
                    events.push(Ok(ResponseEvent::OutputItemAdded(OutputItemAddedEvent {
                        sequence_number: next_sequence(sequence_number),
                        output_index,
                        item,
                    })));
                }
                (output_index, item) => {
                    tracing::warn!(
                        output_index_present = output_index.is_some(),
                        item_error = ?item.err(),
                        payload_bytes = data.len(),
                        "Dropping unparseable response.output_item.added event"
                    );
                }
            }
        }
        "response.output_item.done" => {
            match (
                parse_u32_field(&json, "output_index"),
                parse_output_item_field(&json, "item"),
            ) {
                (Some(output_index), Ok(item)) => {
                    events.push(Ok(ResponseEvent::OutputItemDone(OutputItemDoneEvent {
                        sequence_number: next_sequence(sequence_number),
                        output_index,
                        item,
                    })));
                }
                (output_index, item) => {
                    tracing::warn!(
                        output_index_present = output_index.is_some(),
                        item_error = ?item.err(),
                        payload_bytes = data.len(),
                        "Dropping unparseable response.output_item.done event"
                    );
                }
            }
        }
        "response.refusal.delta" => events.push(
            parse_event_with_sequence(&json, next_sequence(sequence_number))
                .map(ResponseEvent::RefusalDelta),
        ),
        "response.refusal.done" => events.push(
            parse_event_with_sequence(&json, next_sequence(sequence_number))
                .map(ResponseEvent::RefusalDone),
        ),
        "response.content_part.added" => {
            let seq = next_sequence(sequence_number);
            if let Ok(event) = parse_event_with_sequence::<ContentPartAddedEvent>(&json, seq) {
                events.push(Ok(ResponseEvent::ContentPartAdded(event)));
            }
        }
        "response.content_part.done" => {
            let seq = next_sequence(sequence_number);
            if let Ok(event) = parse_event_with_sequence::<ContentPartDoneEvent>(&json, seq) {
                events.push(Ok(ResponseEvent::ContentPartDone(event)));
            }
        }
        "response.output_text.delta" => {
            if let (Some(output_index), Some(content_index), Some(item_id), Some(delta)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "content_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "delta"),
            ) {
                events.push(Ok(ResponseEvent::OutputTextDelta(OutputTextDeltaEvent {
                    sequence_number: next_sequence(sequence_number),
                    item_id,
                    output_index,
                    content_index,
                    delta,
                    logprobs: Vec::new(),
                })));
            }
        }
        "response.output_text.done" => {
            if let (Some(output_index), Some(content_index), Some(item_id), Some(text)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "content_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "text"),
            ) {
                events.push(Ok(ResponseEvent::OutputTextDone(OutputTextDoneEvent {
                    sequence_number: next_sequence(sequence_number),
                    item_id,
                    output_index,
                    content_index,
                    text,
                    logprobs: Vec::new(),
                })));
            }
        }
        "response.custom_tool_call_input.delta" => events.push(
            parse_event_with_sequence(&json, next_sequence(sequence_number))
                .map(ResponseEvent::CustomToolCallInputDelta),
        ),
        "response.custom_tool_call_input.done" => events.push(
            parse_event_with_sequence(&json, next_sequence(sequence_number))
                .map(ResponseEvent::CustomToolCallInputDone),
        ),
        "response.function_call_arguments.delta" => {
            if let (Some(output_index), Some(item_id), Some(delta)) = (
                parse_u32_field(&json, "output_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "delta"),
            ) {
                events.push(Ok(ResponseEvent::FunctionCallArgumentsDelta(
                    FunctionCallArgumentsDeltaEvent {
                        sequence_number: next_sequence(sequence_number),
                        item_id,
                        output_index,
                        delta,
                        field_path: None,
                    },
                )));
            }
        }
        "response.function_call_arguments.done" => {
            if let (Some(output_index), Some(item_id), Some(arguments)) = (
                parse_u32_field(&json, "output_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "arguments"),
            ) {
                events.push(Ok(ResponseEvent::FunctionCallArgumentsDone(
                    FunctionCallArgumentsDoneEvent {
                        sequence_number: next_sequence(sequence_number),
                        item_id,
                        output_index,
                        arguments,
                    },
                )));
            }
        }
        "response.reasoning.delta" => {
            if let (Some(output_index), Some(content_index), Some(item_id), Some(delta)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "content_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "delta"),
            ) {
                events.push(Ok(ResponseEvent::ReasoningDelta(ReasoningDeltaEvent {
                    sequence_number: next_sequence(sequence_number),
                    item_id,
                    output_index,
                    content_index,
                    delta,
                })));
            }
        }
        "response.reasoning.done" => {
            if let (Some(output_index), Some(content_index), Some(item_id), Some(text)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "content_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "text"),
            ) {
                events.push(Ok(ResponseEvent::ReasoningDone(ReasoningDoneEvent {
                    sequence_number: next_sequence(sequence_number),
                    item_id,
                    output_index,
                    content_index,
                    text,
                })));
            }
        }
        "response.reasoning_summary_text.delta" => {
            if let (Some(output_index), Some(summary_index), Some(item_id), Some(delta)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "summary_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "delta"),
            ) {
                events.push(Ok(ResponseEvent::ReasoningSummaryTextDelta(
                    ReasoningSummaryTextDeltaEvent {
                        sequence_number: next_sequence(sequence_number),
                        item_id,
                        output_index,
                        summary_index,
                        delta,
                    },
                )));
            }
        }
        "response.reasoning_summary_text.done" => {
            if let (Some(output_index), Some(summary_index), Some(item_id), Some(text)) = (
                parse_u32_field(&json, "output_index"),
                parse_u32_field(&json, "summary_index"),
                parse_string_field(&json, "item_id"),
                parse_string_field(&json, "text"),
            ) {
                events.push(Ok(ResponseEvent::ReasoningSummaryTextDone(
                    ReasoningSummaryTextDoneEvent {
                        sequence_number: next_sequence(sequence_number),
                        item_id,
                        output_index,
                        summary_index,
                        text,
                    },
                )));
            }
        }
        "error" => {
            let message = json
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .or_else(|| json.get("message").and_then(Value::as_str))
                .unwrap_or("Unknown error")
                .to_string();
            let error_type = json
                .get("error")
                .and_then(|e| {
                    e.get("code")
                        .and_then(crate::inference::error::specific_error_code)
                        .or_else(|| {
                            e.get("type")
                                .and_then(crate::inference::error::specific_error_code)
                        })
                })
                .or_else(|| {
                    json.get("code")
                        .and_then(crate::inference::error::specific_error_code)
                })
                .unwrap_or_else(|| "stream_error".to_string());
            events.push(Ok(ResponseEvent::Error(StreamErrorEvent {
                sequence_number: next_sequence(sequence_number),
                error: StreamErrorDetail {
                    message,
                    error_type,
                },
            })));
        }
        "done" => events.push(Ok(ResponseEvent::Done)),
        _ => {}
    }

    events
}

pub fn capture_usage_extras(metadata: &InferenceStreamMetadataHandle, json: &Value) {
    let payload = json.get("response").unwrap_or(json);
    let usage = payload.get("usage");
    let cost_usd = usage
        .and_then(|value| value.get("cost"))
        .and_then(parse_f64_value)
        .or_else(|| {
            usage.and_then(|value| {
                value
                    .get("cost_details")
                    .and_then(|details| details.get("upstream_inference_cost"))
                    .and_then(parse_f64_value)
            })
        });
    let cache_creation_input_tokens = usage
        .and_then(|value| value.get("input_tokens_details"))
        .and_then(|details| {
            details
                .get("cache_creation_input_tokens")
                .or_else(|| details.get("cache_creation_tokens"))
        })
        .and_then(parse_u32_or_f64_value)
        .unwrap_or(0);

    metadata.set_usage_extras(TurnUsageExtras {
        cache_creation_input_tokens,
        cost_usd,
        model_context_window: None,
        ..TurnUsageExtras::default()
    });
}

pub fn parse_response_snapshot(json: &Value) -> Result<ResponseSnapshot, InferenceError> {
    let mut payload = json.get("response").unwrap_or(json).clone();
    let items = payload
        .get_mut("output")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    let mut snapshot: ResponseSnapshot =
        serde_json::from_value(payload).map_err(|e| InferenceError::StreamParse(e.to_string()))?;
    for (index, item) in items.into_iter().enumerate() {
        match serde_json::from_value(item) {
            Ok(item) => snapshot.output.push(item),
            Err(error) => {
                tracing::warn!(index,%error,"Skipping malformed typed Responses output item")
            }
        }
    }
    Ok(snapshot)
}

pub fn parse_event_with_sequence<T>(json: &Value, sequence_number: u64) -> Result<T, InferenceError>
where
    T: DeserializeOwned,
{
    let mut payload = json.as_object().cloned().ok_or_else(|| {
        InferenceError::StreamParse("SSE event payload was not a JSON object".to_string())
    })?;
    payload.insert("sequence_number".to_string(), json!(sequence_number));
    serde_json::from_value(Value::Object(payload))
        .map_err(|e| InferenceError::StreamParse(e.to_string()))
}

pub fn parse_output_item_field(
    json: &Value,
    key: &str,
) -> Result<ResponseOutputItem, InferenceError> {
    let Some(payload) = json.get(key) else {
        return Err(InferenceError::StreamParse(format!(
            "Missing '{}' in SSE event",
            key
        )));
    };
    serde_json::from_value(payload.clone()).map_err(|e| InferenceError::StreamParse(e.to_string()))
}

pub fn parse_u32_field(json: &Value, key: &str) -> Option<u32> {
    json.get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
}

pub fn parse_f64_value(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|raw| raw.parse::<f64>().ok()))
}

pub fn parse_u32_or_f64_value(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|raw| u32::try_from(raw).ok())
        .or_else(|| value.as_str().and_then(|raw| raw.parse::<u32>().ok()))
        .or_else(|| {
            value.as_f64().and_then(|raw| {
                if raw.is_sign_negative() || raw > u32::MAX as f64 {
                    None
                } else {
                    Some(raw as u32)
                }
            })
        })
}

pub fn parse_string_field(json: &Value, key: &str) -> Option<String> {
    json.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

pub fn next_sequence(counter: &mut u64) -> u64 {
    let value = *counter;
    *counter = counter.saturating_add(1);
    value
}
