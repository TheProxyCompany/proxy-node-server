//! Anthropic Messages ingress for Claude Code seats using the local gateway.
//! Function tools, images, reasoning, and tool results retain their content
//! while the shared inference layer translates the provider wire protocol.
use super::{
    InferenceHttpState, ReadyModel,
    json::{CancelOnDisconnect, open_stream_within_header_grace, stream_error_kind},
};
use crate::inference::anthropic_reasoning;
use crate::inference::{
    ApiFormat, ContentBlock, ImageSource, InferenceRequest, Message, Role, Tool, ToolChoice,
};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::sync::Arc;

#[path = "messages_stream.rs"]
mod stream;
use stream::MessagesStream;

pub(crate) async fn handle_message_request(
    State(state): State<Arc<InferenceHttpState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let seat_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let seat_req = super::SeatRequest::from_token(seat_token);
    let Some(name) = body["model"].as_str() else {
        return invalid("model is required");
    };
    let model =
        match super::require_ready_model(&state, name, ApiFormat::Messages, seat_req.participant())
            .await
        {
            Ok(model) => model,
            Err(response) => return response,
        };
    let mut request = match build_request(&model, &body) {
        Ok(request) => request,
        Err(error) => return invalid(&error),
    };
    request.seat_participant = seat_req.participant().map(str::to_owned);
    state
        .backend
        .record_seat_wire_composition(seat_req.participant(), &request);
    if body["stream"].as_bool().unwrap_or(false) {
        let model = name.to_string();
        let backend = Arc::clone(&state.backend);
        let open_state = match open_stream_within_header_grace(
            Box::pin(async move {
                let mut stream = backend.stream(request).await?;
                let disconnect_guard = CancelOnDisconnect::new(stream.take_cancel());
                Ok((stream, disconnect_guard))
            }),
            "/v1/messages",
            &model,
        )
        .await
        {
            Ok(open_state) => open_state,
            Err(error) => {
                seat_req.record_error(&error);
                return super::map_backend_error(error);
            }
        };
        let output = async_stream::stream! {
            let (mut source, mut disconnect_guard) = match open_state.finish().await {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(
                        model = %model,
                        error = %error,
                        "streaming /v1/messages failed after SSE headers were flushed"
                    );
                    let message = error.to_string();
                    seat_req.record_error(&error);
                    let mut error_obj = json!({"type":stream_error_kind(&error), "message":message});
                    if let Some(status) = error.sse_status_code() {
                        error_obj["status"] = json!(status.as_u16());
                    }
                    super::json::name_routes(&mut error_obj, error.routes());
                    let event = json!({"type":"error", "error":error_obj});
                    yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().event("error").data(event.to_string()));
                    return;
                }
            };
            let seat = seat_req.into_stream(&source);
            let mut adapter = MessagesStream::new(model);
            for event in adapter.start() { yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().event(event["type"].as_str().unwrap()).data(event.to_string())); }
            while let Some(event) = source.next().await {
                match event {
                    Ok(event) => {
                        let usage = match &event {
                            crate::inference::ResponseEvent::ResponseCompleted(p) => {
                                p.response.usage.as_ref()
                            }
                            crate::inference::ResponseEvent::ResponseIncomplete(p) => {
                                p.response.usage.as_ref()
                            }
                            crate::inference::ResponseEvent::ResponseFailed(p) => {
                                p.response.usage.as_ref()
                            }
                            crate::inference::ResponseEvent::Error(p) => {
                                seat.record_error(&p.error.message);
                                p.usage.as_ref()
                            }
                            _ => None,
                        };
                        if let Some(usage) = usage {
                            seat.record_usage(usage);
                        }
                        let event = super::responses::response_event_payload(event).unwrap_or(Value::Null);
                        for mut event in adapter.push(&event) {
                            if event["type"] == "error" && let Some(err) = event.get_mut("error") {
                                seat.record_error(err["message"].as_str().unwrap_or("Upstream response failed"));
                                super::json::name_routes(err, seat.routes());
                            }
                            yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().event(event["type"].as_str().unwrap()).data(event.to_string()));
                        }
                    }
                    Err(error) => {
                        adapter.clear_pending_failure();
                        let message = error.to_string();
                        let backend_error = super::BackendError::from(error);
                        let error_type = stream_error_kind(&backend_error);
                        seat.record_error(&message);
                        let mut error_obj = json!({"type":error_type, "message":message});
                        if let Some(status) = backend_error.sse_status_code() {
                            error_obj["status"] = json!(status.as_u16());
                        }
                        super::json::name_routes(&mut error_obj, seat.routes());
                        let event = json!({"type":"error", "error":error_obj});
                        yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().event("error").data(event.to_string()));
                        break;
                    }
                }
            }
            for mut event in adapter.finish() {
                if event["type"] == "error" && let Some(err) = event.get_mut("error") {
                    seat.record_error(err["message"].as_str().unwrap_or("Upstream response failed"));
                    super::json::name_routes(err, seat.routes());
                }
                yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().event(event["type"].as_str().unwrap()).data(event.to_string()));
            }
            disconnect_guard.disarm();
        };
        return super::json::boxed_sse(output).into_response();
    }
    match super::complete_for_adapter(state.backend.as_ref(), request, &seat_req).await {
        Ok(response) => {
            if let Some(usage) = response.usage.as_ref() {
                seat_req.record_usage(usage);
            }
            Json(message_response(
                name,
                &serde_json::to_value(response).unwrap_or(Value::Null),
            ))
            .into_response()
        }
        Err(error) => {
            seat_req.record_error(&error);
            super::map_backend_error(error)
        }
    }
}

fn invalid(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"type":"error", "error":{"type":"invalid_request_error", "message":message}})),
    )
        .into_response()
}

fn text_content(value: &Value) -> Result<String, String> {
    if let Some(text) = value.as_str() {
        return Ok(text.to_string());
    }
    let blocks = value.as_array().ok_or("content must be text or an array")?;
    let mut text = Vec::new();
    for block in blocks {
        if block["type"] != "text" {
            return Err(format!(
                "Unsupported content type '{}' in text field",
                block["type"]
            ));
        }
        text.push(block["text"].as_str().ok_or("text block requires text")?);
    }
    Ok(text.join("\n"))
}

fn build_request(model: &ReadyModel, body: &Value) -> Result<InferenceRequest, String> {
    for key in ["container", "mcp_servers"] {
        if body.get(key).is_some() {
            return Err(format!(
                "The Proxy gateway does not support Messages field '{key}'"
            ));
        }
    }
    let mut messages = Vec::new();
    for entry in body["messages"]
        .as_array()
        .ok_or("messages must be an array")?
    {
        let role = match entry["role"].as_str() {
            Some("user") => Role::User,
            Some("assistant") => Role::Assistant,
            Some("system") => Role::System,
            _ => return Err("Unsupported message role".into()),
        };
        let mut message = Message {
            role,
            name: None,
            reasoning_content: None,
            content: Vec::new(),
        };
        if let Some(text) = entry["content"].as_str() {
            message.content.push(ContentBlock::Text {
                text: text.into(),
                cache_control: None,
            });
        } else {
            for block in entry["content"]
                .as_array()
                .ok_or("message content must be text or an array")?
            {
                match block["type"].as_str() {
                    Some("text") => message.content.push(ContentBlock::Text {
                        text: block["text"].as_str().ok_or("text required")?.into(),
                        cache_control: block.get("cache_control").filter(|v| !v.is_null()).cloned(),
                    }),
                    Some("tool_use") => message.content.push(ContentBlock::ToolUse {
                        id: block["id"].as_str().ok_or("tool id required")?.into(),
                        name: block["name"].as_str().ok_or("tool name required")?.into(),
                        input: block["input"].clone(),
                        provider_metadata: None,
                    }),
                    Some("tool_result") => {
                        let tool_use_id = block["tool_use_id"]
                            .as_str()
                            .ok_or("tool_use_id required")?;
                        let outer_is_error = block["is_error"].as_bool();
                        let outer_cache =
                            block.get("cache_control").filter(|v| !v.is_null()).cloned();
                        let mut blocks = super::responses::parse::tool_output_value_to_blocks(
                            tool_use_id,
                            block.get("content").unwrap_or(&Value::Null),
                            outer_is_error,
                        )?;
                        if let Some(ContentBlock::ToolResult { cache_control, .. }) =
                            blocks.first_mut()
                            && let Some(mark) = outer_cache
                        {
                            *cache_control = Some(mark);
                        }
                        message.content.extend(blocks);
                    }
                    Some("thinking" | "redacted_thinking") => {
                        if role != Role::Assistant {
                            return Err("Thinking history requires an assistant message".into());
                        }
                        anthropic_reasoning::validate_block(block, true)
                            .map_err(|error| error.to_string())?;
                        message.content.push(ContentBlock::ProviderReasoning {
                            provider: "anthropic".into(),
                            block: block.clone(),
                        });
                    }
                    Some("image") => {
                        let source = &block["source"];
                        let source = match source["type"].as_str() {
                            Some("base64") => ImageSource::normalized_base64(
                                source["media_type"]
                                    .as_str()
                                    .ok_or("image media_type required")?,
                                source["data"].as_str().ok_or("image data required")?,
                            ),
                            Some("url") => ImageSource::from_url_or_data_uri(
                                source["url"].as_str().ok_or("image url required")?,
                            ),
                            _ => return Err("Unsupported image source".into()),
                        };
                        message.content.push(ContentBlock::Image { source });
                    }
                    _ => {
                        return Err(format!(
                            "Unsupported Messages content block '{}'",
                            block["type"]
                        ));
                    }
                }
            }
        }
        messages.push(message);
    }
    let mut request = InferenceRequest::new(model.model.clone(), messages);
    request.max_tokens = Some(
        body["max_tokens"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or("max_tokens must be a positive integer")?,
    );
    match body.get("system").and_then(Value::as_array) {
        // A caller that marked its system blocks keeps them as blocks, marks included.
        Some(blocks) if blocks.iter().any(|block| !block["cache_control"].is_null()) => {
            let mut system = Message {
                role: Role::System,
                name: None,
                reasoning_content: None,
                content: Vec::new(),
            };
            for block in blocks {
                system.content.push(ContentBlock::Text {
                    text: block["text"]
                        .as_str()
                        .ok_or("text block requires text")?
                        .into(),
                    cache_control: block.get("cache_control").filter(|v| !v.is_null()).cloned(),
                });
            }
            request.messages.insert(0, system);
        }
        _ => {
            if let Some(system) = body.get("system") {
                request.system = Some(text_content(system)?);
            }
        }
    }
    request.temperature = body["temperature"].as_f64().map(|v| v as f32);
    request.top_p = body["top_p"].as_f64().map(|v| v as f32);
    request.top_k = body["top_k"].as_i64().map(|v| v as i32);
    if let Some(stops) = body.get("stop_sequences") {
        request.stop_sequences =
            Some(serde_json::from_value(stops.clone()).map_err(|_| "invalid stop_sequences")?);
    }
    if let Some(tools) = body.get("tools") {
        let mut definitions = Vec::new();
        for tool in tools.as_array().ok_or("tools must be an array")? {
            if tool.get("type").is_some_and(|value| value != "custom") {
                return Err(format!(
                    "Unsupported built-in Messages tool '{}'",
                    tool["type"]
                ));
            }
            definitions.push(Tool {
                name: tool["name"].as_str().ok_or("tool name required")?.into(),
                description: tool["description"].as_str().unwrap_or("").into(),
                input_schema: tool["input_schema"].clone(),
            });
        }
        request = request.with_core_tools(definitions);
    }
    if let Some(choice) = body.get("tool_choice") {
        request.tool_choice = Some(match choice["type"].as_str() {
            Some("auto") => ToolChoice::Auto,
            Some("any") => ToolChoice::Required,
            Some("none") => ToolChoice::None,
            Some("tool") => ToolChoice::Tool {
                name: choice["name"]
                    .as_str()
                    .ok_or("tool choice name required")?
                    .into(),
            },
            _ => return Err("Unsupported tool_choice".into()),
        });
    }
    let mut config = request
        .model
        .request_config
        .take()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    if let Some(thinking) = body.get("thinking") {
        config.insert("thinking".into(), thinking.clone());
    }
    if let Some(cache_control) = body.get("cache_control").filter(|v| !v.is_null()) {
        config.insert("cache_control".into(), cache_control.clone());
    }
    if let Some(output_config) = body.get("output_config") {
        if let Some(effort) = output_config["effort"].as_str() {
            request.reasoning_effort = Some(effort.into());
        }
        if output_config.get("format").is_some() {
            return Err("Messages output_config.format is not supported; use JSON schema through the OpenAI endpoint".into());
        }
    }
    if let Some(disabled) = body["tool_choice"]
        .get("disable_parallel_tool_use")
        .and_then(Value::as_bool)
    {
        config.insert("parallel_tool_calls".into(), json!(!disabled));
    }
    if !config.is_empty() {
        request.model.request_config = Some(Value::Object(config));
    }
    Ok(request)
}

fn message_usage(usage: &Value) -> Value {
    let mut result = json!({"input_tokens":usage["input_tokens"].as_u64().unwrap_or(0), "output_tokens":usage["output_tokens"].as_u64().unwrap_or(0)});
    if let (Some(id), Some(cost)) = (
        usage["request_id"].as_str(),
        usage["billed_cost_usd"].as_f64(),
    ) {
        result["request_id"] = json!(id);
        result["billed_cost_usd"] = json!(cost);
    }
    result
}

fn message_response(model: &str, response: &Value) -> Value {
    let mut content = Vec::new();
    for item in response["output"].as_array().into_iter().flatten() {
        match item["type"].as_str() {
            Some("function_call") => content.push(json!({"type":"tool_use", "id":item["call_id"], "name":item["name"], "input":serde_json::from_str::<Value>(item["arguments"].as_str().unwrap_or("{}")).unwrap_or(Value::Null)})),
            Some("message") => for part in item["content"].as_array().into_iter().flatten() { if part["type"] == "output_text" { content.push(json!({"type":"text", "text":part["text"]})); } },
            Some("reasoning") if anthropic_reasoning::is_anthropic_model(model) => {
                content.extend(anthropic_reasoning::blocks_from_metadata(item.get("provider_metadata")));
            },
            _ => {},
        }
    }
    let tools = content.iter().any(|c| c["type"] == "tool_use");
    json!({"id":response["id"], "type":"message", "role":"assistant", "model":model, "content":content,
        "stop_reason":if tools {"tool_use"} else if response["status"] == "incomplete" {"max_tokens"} else {"end_turn"}, "stop_sequence":null,
        "usage":message_usage(&response["usage"])})
}
