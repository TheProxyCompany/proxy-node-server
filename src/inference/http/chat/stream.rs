#![allow(unused_imports)]
use super::*;
use crate::inference::http::{SeatRequest, SeatStream};

pub(crate) async fn stream_chat_responses(
    state: Arc<InferenceHttpState>,
    requested_model: String,
    inference_requests: Vec<InferenceRequest>,
    seat_req: SeatRequest,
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
            seat_req.record_error(&error);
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
                seat_req.record_error(&error);
                yield Ok(emit_stream_error(
                    &requested_model,
                    0,
                    stream_error_kind(&error),
                    error.sse_status_code(),
                    &error.to_string(),
                    None,
                    error.routes(),
                    None,
                ));
                yield Ok(crate::inference::http::sse_data_event("[DONE]"));
                return;
            }
        };

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut seats = std::collections::HashMap::new();
        for (index, mut inference_stream, mut disconnect_guard) in indexed_streams {
            let seat = seat_req.clone().into_stream(&inference_stream);
            seats.insert(index, seat);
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
                        let seat = seats.get(&index);
                        let routes = seat.map(SeatStream::routes).unwrap_or(&[]);
                        yield Ok(emit_stream_error(
                            &requested_model,
                            index,
                            stream_error_kind(&backend_error),
                            backend_error.sse_status_code(),
                            &message,
                            seat,
                            routes,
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
                ResponseEvent::OutputItemDone(crate::inference::responses_wire::OutputItemDoneEvent {
                    item: ResponseOutputItem::Reasoning(reasoning), ..
                }) => {
                    let Some(extra_content) = crate::inference::cloud::chat_completions::google_extra_content(
                        reasoning.provider_metadata.as_ref(),
                    ) else { continue };
                    ChatCompletionChunk::with_choice(
                        &completion_id, created_at, &requested_model, index,
                        ChatMessageDelta { extra_content: Some(extra_content), ..Default::default() }, None,
                    )
                }
                ResponseEvent::OutputItemDone(payload) => {
                    let next_tool_index = tool_indices
                        .get(&(index, payload.output_index))
                        .copied()
                        .unwrap_or_else(|| tool_counts.get(&index).copied().unwrap_or(0));
                    let Some(tool_call) = ChatToolCall::from_output_item(
                        Some(next_tool_index),
                        &payload.item,
                        &requested_model,
                    ) else {
                        continue;
                    };
                    tool_indices.entry((index, payload.output_index)).or_insert_with(|| {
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
                            tool_calls: Some(vec![tool_call]),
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
                    &seat_req,
                    &mut terminal_usage,
                ),
                ResponseEvent::ResponseIncomplete(payload) if crate::inference::http::responses::abnormal_incomplete(payload.response.incomplete_details.as_ref().map(|d| d.reason.as_str())) => {
                    let usage = payload.response.usage;
                    if let Some(usage) = &usage { seat_req.record_usage(usage); }
                    terminal_usage.insert(index, usage.clone());
                    pending_failures.remove(&index);
                    if reported_errors.insert(index) {
                        let reason = payload.response.incomplete_details.as_ref().map(|d| d.reason.as_str());
                        let message = crate::inference::http::responses::incomplete_message(reason);
                        let seat = seats.get(&index);
                        yield Ok(emit_stream_error(&requested_model, index, "inference_error", Some(StatusCode::BAD_GATEWAY),
                            &message, seat, seat.map(SeatStream::routes).unwrap_or(&[]), usage.as_ref().filter(|_| expected_usage == 1)));
                    }
                    continue;
                }
                ResponseEvent::ResponseIncomplete(payload) => record_terminal_snapshot(
                    &completion_id,
                    created_at,
                    &requested_model,
                    index,
                    &payload.response,
                    false,
                    &seat_req,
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
                        let seat = seats.get(&index);
                        let routes = seat.map(SeatStream::routes).unwrap_or(&[]);
                        yield Ok(emit_stream_error(
                            &requested_model,
                            index,
                            &payload.error.error_type,
                            status,
                            &payload.error.message,
                            seat,
                            routes,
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
            let seat = seats.get(&index);
            let routes = seat.map(SeatStream::routes).unwrap_or(&[]);
            yield Ok(emit_stream_error(
                &requested_model,
                index,
                "inference_error",
                None,
                "Model inference failed without an error detail.",
                seat,
                routes,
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
    seat_req: &SeatRequest,
    terminal_usage: &mut std::collections::BTreeMap<
        usize,
        Option<crate::inference::responses_wire::ResponseUsage>,
    >,
) -> ChatCompletionChunk {
    terminal_usage.insert(index, snapshot.usage.clone());
    if let Some(usage) = snapshot.usage.as_ref() {
        seat_req.record_usage(usage);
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_stream_error(
    requested_model: &str,
    index: usize,
    error_type: &str,
    status: Option<StatusCode>,
    message: &str,
    seat: Option<&SeatStream>,
    routes: &[crate::inference::RouteFailure],
    usage: Option<&crate::inference::responses_wire::ResponseUsage>,
) -> axum::response::sse::Event {
    if let Some(seat) = seat {
        seat.record_error(message);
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
    crate::inference::http::json::name_routes(&mut error_obj, routes);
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
