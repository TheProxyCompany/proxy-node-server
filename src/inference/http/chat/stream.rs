#![allow(unused_imports)]
use super::*;

pub(crate) async fn stream_chat_responses(
    state: Arc<InferenceHttpState>,
    requested_model: String,
    inference_requests: Vec<InferenceRequest>,
    seat_token: Option<String>,
) -> Response {
    let expected_usage = inference_requests.len();
    let backend = Arc::clone(&state.backend);
    let open_state = match open_stream_within_header_grace(
        Box::pin(async move {
            let mut indexed_streams = Vec::with_capacity(inference_requests.len());
            for (index, inference_request) in inference_requests.into_iter().enumerate() {
                let mut stream = backend.stream(inference_request).await?;
                let disconnect_guard = CancelOnDisconnect::new(stream.take_cancel());
                indexed_streams.push((index, stream, disconnect_guard));
            }
            Ok(indexed_streams)
        }),
        "/v1/chat/completions",
        &requested_model,
    )
    .await
    {
        Ok(open_state) => open_state,
        Err(error) => {
            if let Some(token) = seat_token.as_deref() {
                crate::inference::seat_usage::record_error(token, &error.to_string());
            }
            return crate::inference::http::map_backend_error(error);
        }
    };

    let completion_id = generate_chat_completion_id();
    let created_at = now_timestamp();

    let event_stream = stream! {
        let indexed_streams = match open_state.finish().await {
            Ok(indexed_streams) => indexed_streams,
            Err(error) => {
                tracing::warn!(
                    model = %requested_model,
                    error = %error,
                    "streaming /v1/chat/completions failed after SSE headers were flushed"
                );
                yield Ok(emit_stream_error(
                    &requested_model,
                    0,
                    stream_error_kind(&error),
                    error.sse_status_code(),
                    &error.to_string(),
                    seat_token.as_deref(),
                    None,
                ));
                yield Ok(crate::inference::http::sse_data_event("[DONE]"));
                return;
            }
        };

        let (tx, mut rx) = mpsc::unbounded_channel();
        for (index, mut inference_stream, mut disconnect_guard) in indexed_streams {
            let tx = tx.clone();
            tokio::spawn(async move {
                loop {
                    let result = tokio::select! {
                        biased;
                        _ = tx.closed() => return,
                        event = inference_stream.next() => match event {
                            Some(event) => event,
                            None => {
                                disconnect_guard.disarm();
                                return;
                            },
                        },
                    };
                    if tx.send((index, result)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tx);

        let mut role_sent = HashSet::new();
        let mut thinking_items = HashSet::new();
        let mut provider_state_items = HashSet::new();
        let mut tool_indices = std::collections::HashMap::<(usize, u32), usize>::new();
        let mut tool_counts = std::collections::HashMap::<usize, usize>::new();
        let mut terminal_usage = std::collections::BTreeMap::<usize, Option<crate::inference::responses_wire::ResponseUsage>>::new();
        let mut pending_failures = std::collections::BTreeSet::new();
        let mut reported_errors = HashSet::new();
        while let Some((index, result)) = rx.recv().await {
            let event = match result {
                Ok(event) => event,
                Err(error) => {
                    terminal_usage.entry(index).or_insert(None);
                    pending_failures.remove(&index);
                    if reported_errors.insert(index) {
                        let message = error.to_string();
                        let backend_error = crate::inference::http::BackendError::from(error);
                        yield Ok(emit_stream_error(
                            &requested_model,
                            index,
                            stream_error_kind(&backend_error),
                            backend_error.sse_status_code(),
                            &message,
                            seat_token.as_deref(),
                            None,
                        ));
                    }
                    continue;
                }
            };

            if let ResponseEvent::OutputItemDone(payload) = &event
                && let ResponseOutputItem::Reasoning(reasoning) = &payload.item
                    && let Some(details) = reasoning
                        .provider_metadata
                        .as_ref()
                        .and_then(|metadata| metadata["openrouter"]["reasoning_details"].as_array())
                        .filter(|details| !details.is_empty())
                    {
                        let delta = ChatMessageDelta {
                            reasoning_details: Some(details.clone()),
                            ..Default::default()
                        };
                        match ChatCompletionChunk::with_choice(&completion_id, created_at, &requested_model, index, delta, None).into_sse() {
                            Ok(event) => yield Ok(event),
                            Err(_) => break,
                        }
                        continue;
                    }
            if let Some(thinking) =
                anthropic_stream_delta(&event, index, &requested_model, &mut thinking_items)
            {
                let delta = ChatMessageDelta {
                    extra_content: Some(json!({"anthropic":{"thinking":thinking}})),
                    ..Default::default()
                };
                match ChatCompletionChunk::with_choice(&completion_id, created_at, &requested_model, index, delta, None).into_sse() {
                    Ok(event) => yield Ok(event),
                    Err(_) => break,
                }
                continue;
            }
            let chunk = match event {
                ResponseEvent::OutputItemAdded(crate::inference::responses_wire::OutputItemAddedEvent {
                    output_index,
                    item: ResponseOutputItem::Reasoning(reasoning),
                    ..
                }) => {
                    if reasoning.provider_metadata.is_some() {
                        provider_state_items.insert((index, output_index));
                    }
                    continue;
                }
                ResponseEvent::ReasoningDelta(crate::inference::responses_wire::ReasoningDeltaEvent {
                    output_index,
                    delta,
                    ..
                })
                | ResponseEvent::ReasoningSummaryTextDelta(
                    crate::inference::responses_wire::ReasoningSummaryTextDeltaEvent {
                        output_index,
                        delta,
                        ..
                    },
                ) if !provider_state_items.contains(&(index, output_index)) => {
                    ChatCompletionChunk::with_choice(
                        &completion_id,
                        created_at,
                        &requested_model,
                        index,
                        ChatMessageDelta {
                            reasoning_content: Some(delta),
                            ..Default::default()
                        },
                        None,
                    )
                }
                ResponseEvent::OutputTextDelta(payload) => ChatCompletionChunk::with_choice(
                    &completion_id,
                    created_at,
                    &requested_model,
                    index,
                    ChatMessageDelta {
                        role: role_sent.insert(index).then(|| "assistant".to_string()),
                        content: Some(payload.delta),
                        ..Default::default()
                    },
                    None,
                ),
                ResponseEvent::OutputItemDone(payload) => {
                    let ResponseOutputItem::FunctionCall(call) = payload.item else {
                        continue;
                    };
                    let tool_index = *tool_indices
                        .entry((index, payload.output_index))
                        .or_insert_with(|| {
                            let count = tool_counts.entry(index).or_default();
                            let slot = *count;
                            *count += 1;
                            slot
                        });
                    ChatCompletionChunk::with_choice(
                        &completion_id,
                        created_at,
                        &requested_model,
                        index,
                        ChatMessageDelta {
                            tool_calls: Some(vec![ChatToolCall::from_call(
                                Some(tool_index),
                                call.call_id,
                                call.name,
                                call.arguments,
                                &requested_model,
                                call.metadata.as_ref(),
                            )]),
                            ..Default::default()
                        },
                        None,
                    )
                }
                ResponseEvent::ResponseCompleted(payload) => record_terminal_snapshot(
                    &completion_id,
                    created_at,
                    &requested_model,
                    index,
                    &payload.response,
                    true,
                    seat_token.as_deref(),
                    &mut terminal_usage,
                ),
                ResponseEvent::ResponseIncomplete(payload) => record_terminal_snapshot(
                    &completion_id,
                    created_at,
                    &requested_model,
                    index,
                    &payload.response,
                    false,
                    seat_token.as_deref(),
                    &mut terminal_usage,
                ),
                ResponseEvent::ResponseFailed(payload) => {
                    terminal_usage.insert(index, payload.response.usage.clone());
                    if !reported_errors.contains(&index) {
                        pending_failures.insert(index);
                    }
                    continue;
                }
                ResponseEvent::Error(payload) => {
                    pending_failures.remove(&index);
                    terminal_usage.entry(index).or_insert(None);
                    if reported_errors.insert(index) {
                        let usage = (expected_usage == 1)
                            .then(|| terminal_usage.get(&index).and_then(Option::as_ref))
                            .flatten();
                        let status =
                            crate::inference::InferenceError::sse_status_from_error_type(
                                &payload.error.error_type,
                            )
                            .and_then(|code| StatusCode::from_u16(code).ok());
                        yield Ok(emit_stream_error(
                            &requested_model,
                            index,
                            &payload.error.error_type,
                            status,
                            &payload.error.message,
                            seat_token.as_deref(),
                            usage,
                        ));
                    }
                    continue;
                }
                _ => continue,
            };
            match chunk.into_sse() {
                Ok(event) => yield Ok(event),
                Err(_) => break,
            }
        }

        for index in pending_failures {
            let usage = (expected_usage == 1)
                .then(|| terminal_usage.get(&index).and_then(Option::as_ref))
                .flatten();
            yield Ok(emit_stream_error(
                &requested_model,
                index,
                "inference_error",
                None,
                "Model inference failed without an error detail.",
                seat_token.as_deref(),
                usage,
            ));
        }

        if terminal_usage.len() == expected_usage && terminal_usage.values().all(Option::is_some) {
            let mut values = terminal_usage.values().flatten();
            if let Some(first) = values.next() {
                let mut usage = ChatCompletionUsage::from_response(first);
                for next in values {
                    usage.add(next);
                }
                let chunk = ChatCompletionChunk {
                    id: completion_id.clone(),
                    object: CHAT_COMPLETION_CHUNK_OBJECT,
                    created: created_at,
                    model: requested_model.clone(),
                    choices: Vec::new(),
                    usage: Some(usage),
                    system_fingerprint: None,
                };
                if let Ok(event) = chunk.into_sse() {
                    yield Ok(event);
                }
            }
        }
        yield Ok(crate::inference::http::sse_data_event("[DONE]"));
    };

    crate::inference::http::json::boxed_sse(event_stream).into_response()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_terminal_snapshot(
    completion_id: &str,
    created_at: i64,
    requested_model: &str,
    index: usize,
    snapshot: &crate::inference::responses_wire::ResponseSnapshot,
    include_generation: bool,
    seat_token: Option<&str>,
    terminal_usage: &mut std::collections::BTreeMap<
        usize,
        Option<crate::inference::responses_wire::ResponseUsage>,
    >,
) -> ChatCompletionChunk {
    terminal_usage.insert(index, snapshot.usage.clone());
    if let (Some(token), Some(usage)) = (seat_token, snapshot.usage.as_ref()) {
        record_seat_usage(token, usage);
    }
    ChatCompletionChunk::with_choice(
        completion_id,
        created_at,
        requested_model,
        index,
        ChatMessageDelta {
            generation: include_generation
                .then(|| snapshot.generation.clone())
                .flatten(),
            ..Default::default()
        },
        Some(finish_reason_for_output(
            &snapshot.output,
            snapshot.status,
            None,
        )),
    )
}

pub(crate) fn emit_stream_error(
    requested_model: &str,
    index: usize,
    error_type: &str,
    status: Option<StatusCode>,
    message: &str,
    seat_token: Option<&str>,
    usage: Option<&crate::inference::responses_wire::ResponseUsage>,
) -> axum::response::sse::Event {
    if let Some(token) = seat_token {
        crate::inference::seat_usage::record_error(token, message);
    }
    tracing::warn!(
        model = %requested_model,
        index,
        %error_type,
        status = status.map(|code| code.as_u16()),
        error = %message,
        "Chat inference stream failed"
    );
    let mut error_obj = json!({"message":message,"type":error_type,"param":null,"code":null});
    if let Some(status) = status {
        error_obj["status"] = json!(status.as_u16());
    }
    let mut payload = json!({"error": error_obj});
    if let Some(usage) = usage {
        payload["usage"] = json!(ChatCompletionUsage::from_response(usage));
    }
    crate::inference::http::sse_json_event("error", &payload).expect("serialize stream error")
}

pub(crate) fn anthropic_stream_delta(
    event: &ResponseEvent,
    choice: usize,
    model: &str,
    thinking_items: &mut HashSet<(usize, u32)>,
) -> Option<Value> {
    if !anthropic_reasoning::is_anthropic_model(model) {
        return None;
    }
    match event {
        ResponseEvent::OutputItemAdded(payload) => {
            let ResponseOutputItem::Reasoning(reasoning) = &payload.item else {
                return None;
            };
            let blocks =
                reasoning.provider_metadata.as_ref()?["anthropic"]["thinking"].as_array()?;
            if blocks.len() > 1 {
                return None;
            }
            let block = blocks.first()?;
            match block["type"].as_str()? {
                "thinking" => {
                    thinking_items.insert((choice, payload.output_index));
                    Some(json!({"type":"thinking","thinking":"","signature":""}))
                }
                "redacted_thinking" => Some(block.clone()),
                _ => None,
            }
        }
        ResponseEvent::ReasoningSummaryTextDelta(payload)
            if thinking_items.contains(&(choice, payload.output_index)) =>
        {
            Some(json!({"type":"thinking_delta","thinking":payload.delta}))
        }
        ResponseEvent::OutputItemDone(payload) => {
            let ResponseOutputItem::Reasoning(reasoning) = &payload.item else {
                return None;
            };
            let blocks =
                anthropic_reasoning::blocks_from_metadata(reasoning.provider_metadata.as_ref());
            if blocks.len() > 1 {
                return Some(Value::Array(blocks));
            }
            if !thinking_items.remove(&(choice, payload.output_index)) {
                return None;
            }
            Some(
                json!({"type":"signature_delta","signature":blocks.first()?["signature"].as_str()?}),
            )
        }
        _ => None,
    }
}

pub(crate) fn response_to_chat_choice(
    response: &ResponseObject,
    index: usize,
) -> ChatCompletionChoice {
    let details: Vec<Value> = response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::Reasoning(reasoning) => {
                reasoning.provider_metadata.as_ref()?["openrouter"]["reasoning_details"]
                    .as_array()
                    .cloned()
            }
            _ => None,
        })
        .flatten()
        .collect();
    let content = primary_response_text(response);
    let tool_calls = response_tool_calls(response);
    let thinking: Vec<Value> = if anthropic_reasoning::is_anthropic_model(&response.model) {
        response
            .output
            .iter()
            .filter_map(|item| match item {
                ResponseOutputItem::Reasoning(reasoning) => Some(reasoning),
                _ => None,
            })
            .flat_map(|reasoning| {
                anthropic_reasoning::blocks_from_metadata(reasoning.provider_metadata.as_ref())
            })
            .collect()
    } else {
        Vec::new()
    };
    let reasoning = response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::Reasoning(reasoning) if reasoning.provider_metadata.is_none() => {
                Some(crate::inference::reasoning_item_text(reasoning))
            }
            _ => None,
        })
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    ChatCompletionChoice {
        index,
        message: ChatMessageDelta {
            reasoning_content: (!reasoning.is_empty()).then_some(reasoning),
            generation: response
                .generation
                .clone()
                .filter(|_| response.status == crate::inference::OutputStatus::Completed),
            reasoning_details: (!details.is_empty()).then_some(details),
            extra_content: (!thinking.is_empty())
                .then(|| json!({"anthropic":{"thinking":thinking}})),
            role: Some("assistant".to_string()),
            content: (!content.is_empty()).then_some(content),
            tool_calls: (!tool_calls.is_empty()).then_some(tool_calls),
        },
        finish_reason: Some(finish_reason_for_output(
            &response.output,
            response.status,
            response
                .incomplete_details
                .as_ref()
                .map(|details| details.reason.as_str()),
        )),
        logprobs: None,
    }
}

pub(crate) fn primary_response_text(response: &ResponseObject) -> String {
    let mut text = String::new();
    for item in &response.output {
        if let ResponseOutputItem::Message(message) = item {
            for part in &message.content {
                text.push_str(part.text.as_str());
            }
        }
    }
    text
}

pub(crate) fn response_tool_calls(response: &ResponseObject) -> Vec<ChatToolCall> {
    response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::CustomToolCall(call) => Some(ChatToolCall::from_call(
                None,
                call.call_id.clone(),
                call.name.clone(),
                serde_json::json!({"input":call.input}).to_string(),
                &response.model,
                None,
            )),
            ResponseOutputItem::FunctionCall(call) => Some(ChatToolCall::from_call(
                None,
                call.call_id.clone(),
                call.name.clone(),
                call.arguments.clone(),
                &response.model,
                call.metadata.as_ref(),
            )),
            _ => None,
        })
        .collect()
}

pub(crate) fn finish_reason_for_output(
    output: &[ResponseOutputItem],
    status: crate::inference::OutputStatus,
    incomplete_reason: Option<&str>,
) -> String {
    if output.iter().any(|item| {
        matches!(
            item,
            ResponseOutputItem::FunctionCall(_) | ResponseOutputItem::CustomToolCall(_)
        )
    }) {
        return "tool_calls".to_string();
    }
    match status {
        crate::inference::OutputStatus::Completed | crate::inference::OutputStatus::InProgress => {
            "stop".to_string()
        }
        crate::inference::OutputStatus::Incomplete => {
            incomplete_reason.unwrap_or("length").to_string()
        }
        crate::inference::OutputStatus::Failed => "error".to_string(),
    }
}

pub(crate) fn generate_chat_completion_id() -> String {
    format!("chatcmpl-{}", uuid::Uuid::new_v4().simple())
}

pub(crate) fn now_timestamp() -> i64 {
    chrono::Utc::now().timestamp()
}
