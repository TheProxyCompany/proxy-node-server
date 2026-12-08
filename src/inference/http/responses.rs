use std::collections::HashMap;
use std::sync::Arc;

use crate::inference::responses_wire::{
    FunctionCallOutputContent, ResponseInputItem, ResponsesInput,
};
use crate::inference::{ApiFormat, ContentBlock, InferenceRequest, Message, ResponseEvent, Role};
use async_stream::stream;
use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::InferenceHttpState;
use super::json::{CancelOnDisconnect, open_stream_within_header_grace, stream_error_kind};

#[path = "responses_parse.rs"]
pub(crate) mod parse;
use parse::{
    normalize_reasoning_effort, parse_role, parse_tool_choice, parse_tool_input_object,
    parse_tools, response_content_to_blocks, tool_call_to_block, tool_output_value_to_blocks,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReasoningValue {
    Bool(bool),
    Effort(String),
    Object { effort: String },
}

impl ReasoningValue {
    fn normalized_effort(&self) -> Result<Option<String>, String> {
        match self {
            Self::Bool(false) => Ok(None),
            Self::Bool(true) => Ok(Some("medium".to_string())),
            Self::Effort(value) => normalize_reasoning_effort(value),
            Self::Object { effort } => normalize_reasoning_effort(effort),
        }
    }

    fn enabled(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::Effort(_) | Self::Object { .. } => Some(true),
        }
    }

    fn as_response_value(&self) -> Result<Option<Value>, String> {
        self.normalized_effort()
            .map(|value| value.map(|effort| json!({ "effort": effort })))
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResponsesRequestBody {
    model: String,
    #[serde(default)]
    input: Option<Value>,
    #[serde(default)]
    messages: Option<Vec<super::chat::request::ChatMessage>>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    stream_options: Option<Value>,
    #[serde(default)]
    truncation: Option<String>,
    #[serde(default)]
    parallel_tool_calls: Option<bool>,
    #[serde(default)]
    max_tool_calls: Option<i32>,
    #[serde(default)]
    instructions: Option<String>,
    #[serde(default, alias = "max_completion_tokens", alias = "max_tokens")]
    max_output_tokens: Option<i32>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_p: Option<f64>,
    #[serde(default)]
    presence_penalty: Option<f64>,
    #[serde(default)]
    frequency_penalty: Option<f64>,
    #[serde(default)]
    top_k: Option<i32>,
    #[serde(default)]
    min_p: Option<f64>,
    #[serde(default)]
    top_logprobs: Option<i32>,
    #[serde(default)]
    tool_choice: Option<Value>,
    #[serde(default)]
    tools: Option<Vec<Value>>,
    #[serde(default)]
    text: Option<Value>,
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    reasoning: Option<ReasoningValue>,
    #[serde(default)]
    reasoning_effort: Option<String>,
    #[serde(default)]
    include: Option<Vec<String>>,
    #[serde(default)]
    metadata: Option<HashMap<String, String>>,
    #[serde(default)]
    previous_response_id: Option<String>,
    #[serde(default)]
    store: Option<bool>,
    #[serde(default)]
    background: Option<bool>,
    #[serde(default)]
    cache_control: Option<Value>,
}

pub(crate) async fn handle_response_request(
    State(state): State<Arc<InferenceHttpState>>,
    headers: axum::http::HeaderMap,
    payload: Result<Json<ResponsesRequestBody>, JsonRejection>,
) -> Response {
    let seat_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_string);
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let _ = (
        &request.stream_options,
        &request.task,
        &request.include,
        &request.previous_response_id,
        &request.store,
        &request.background,
    );

    let model = match super::require_ready_model(
        state.as_ref(),
        request.model.as_str(),
        ApiFormat::Responses,
        seat_token
            .as_deref()
            .and_then(crate::inference::seat_usage::participant_for_token),
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let inference_request = match build_inference_request(&model, &request) {
        Ok(inference_request) => inference_request,
        Err(message) => return super::json_detail_response(StatusCode::BAD_REQUEST, message),
    };

    let seat_participant = seat_token
        .as_deref()
        .and_then(crate::inference::seat_usage::participant_for_token);
    state
        .backend
        .record_seat_wire_composition(seat_participant, &inference_request);

    if request.stream.unwrap_or(false) {
        let model_name = request.model.clone();
        let backend = Arc::clone(&state.backend);
        let open_state = match open_stream_within_header_grace(
            Box::pin(async move {
                let mut stream = backend.stream(inference_request).await?;
                let disconnect_guard = CancelOnDisconnect::new(stream.take_cancel());
                Ok((stream, disconnect_guard))
            }),
            "/v1/responses",
            &model_name,
        )
        .await
        {
            Ok(open_state) => open_state,
            Err(error) => {
                if let Some(token) = seat_token.as_deref() {
                    crate::inference::seat_usage::record_error(token, &error.to_string());
                }
                return super::map_backend_error(error);
            }
        };

        let event_stream = stream! {
            let (mut inference_stream, mut disconnect_guard) = match open_state.finish().await {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(
                        model = %model_name,
                        error = %error,
                        "streaming /v1/responses failed after SSE headers were flushed"
                    );
                    let message = error.to_string();
                    if let Some(token) = seat_token.as_deref() {
                        crate::inference::seat_usage::record_error(token, &message);
                    }
                    yield Ok(responses_error_event(
                        stream_error_kind(&error),
                        error.sse_status_code(),
                        &message,
                    ));
                    return;
                }
            };

            while let Some(result) = inference_stream.next().await {
                let event = match result {
                    Ok(event) => event,
                    Err(error) => {
                        let message = error.to_string();
                        let backend_error = super::BackendError::from(error);
                        let error_type = stream_error_kind(&backend_error);
                        if let Some(token) = seat_token.as_deref() {
                            crate::inference::seat_usage::record_error(token, &message);
                        }
                        yield Ok(responses_error_event(
                            error_type,
                            backend_error.sse_status_code(),
                            &message,
                        ));
                        break;
                    }
                };

                match &event {
                    ResponseEvent::ResponseCompleted(payload) => {
                        if let (Some(token), Some(usage)) =
                            (seat_token.as_deref(), payload.response.usage.as_ref())
                        {
                            super::chat::record_seat_usage(token, usage);
                        }
                    }
                    ResponseEvent::ResponseIncomplete(payload) => {
                        if let (Some(token), Some(usage)) =
                            (seat_token.as_deref(), payload.response.usage.as_ref())
                        {
                            super::chat::record_seat_usage(token, usage);
                        }
                    }
                    ResponseEvent::ResponseFailed(payload) => {
                        if let (Some(token), Some(usage)) =
                            (seat_token.as_deref(), payload.response.usage.as_ref())
                        {
                            super::chat::record_seat_usage(token, usage);
                        }
                    }
                    ResponseEvent::Error(payload) => {
                        if let Some(token) = seat_token.as_deref() {
                            crate::inference::seat_usage::record_error(
                                token,
                                &payload.error.message,
                            );
                        }
                    }
                    _ => {}
                }

                if matches!(event, ResponseEvent::Done) {
                    yield Ok(super::sse_data_event("[DONE]"));
                    break;
                }

                let event_name = event.event_type().to_string();
                match response_event_payload(event) {
                    Ok(payload) => match super::sse_json_event(event_name.as_str(), &payload) {
                        Ok(event) => yield Ok(event),
                        Err(_) => break,
                    },
                    Err(_) => break,
                }
            }
            disconnect_guard.disarm();
        };

        return super::json::boxed_sse(event_stream).into_response();
    }

    match state.backend.complete(inference_request).await {
        Ok(response) => {
            if let (Some(token), Some(usage)) = (seat_token.as_deref(), response.usage.as_ref()) {
                super::chat::record_seat_usage(token, usage);
            }
            let choice = super::chat::response_to_chat_choice(&response, 0);
            let mut payload = serde_json::to_value(response)
                .unwrap_or_else(|_| json!({ "detail": "Failed to serialize response." }));
            if let Some(object) = payload.as_object_mut() {
                object.insert("choices".to_string(), json!([choice]));
                object.insert("model".to_string(), Value::String(request.model));
                object.insert(
                    "parallel_tool_calls".to_string(),
                    Value::Bool(request.parallel_tool_calls.unwrap_or(false)),
                );
                object.insert(
                    "tool_choice".to_string(),
                    request
                        .tool_choice
                        .clone()
                        .unwrap_or_else(|| Value::String("auto".to_string())),
                );
                object.insert(
                    "tools".to_string(),
                    Value::Array(request.tools.clone().unwrap_or_default()),
                );
                if let Some(truncation) = request.truncation.clone() {
                    object.insert("truncation".to_string(), Value::String(truncation));
                }
                if let Some(text) = request.text.clone() {
                    object.insert("text".to_string(), text);
                }
                if let Some(max_tool_calls) = request.max_tool_calls {
                    object.insert("max_tool_calls".to_string(), json!(max_tool_calls));
                }
                if let Some(metadata) = request.metadata.clone() {
                    object.insert("metadata".to_string(), json!(metadata));
                }
                if let Some(reasoning_value) = request.reasoning.as_ref()
                    && let Ok(Some(reasoning_payload)) = reasoning_value.as_response_value()
                {
                    object.insert("reasoning".to_string(), reasoning_payload);
                }
            }
            Json(payload).into_response()
        }
        Err(error) => {
            if let Some(token) = seat_token.as_deref() {
                crate::inference::seat_usage::record_error(token, &error.to_string());
            }
            super::map_backend_error(error)
        }
    }
}

fn responses_error_event(
    error_type: &str,
    status: Option<StatusCode>,
    message: &str,
) -> axum::response::sse::Event {
    let mut error_obj = json!({
        "type": error_type,
        "message": message,
    });
    let mut payload = json!({
        "type": "error",
        "code": error_type,
        "message": message,
    });
    if let Some(status) = status {
        let code = json!(status.as_u16());
        error_obj["status"] = code.clone();
        payload["status"] = code;
    }
    payload["error"] = error_obj;
    super::sse_json_event("error", &payload).expect("serialize error event")
}

fn build_inference_request(
    model: &super::ReadyModel,
    request: &ResponsesRequestBody,
) -> Result<InferenceRequest, String> {
    let reasoning_effort = match request
        .reasoning
        .as_ref()
        .map(ReasoningValue::normalized_effort)
        .transpose()?
        .flatten()
    {
        Some(effort) => Some(effort),
        None => request
            .reasoning_effort
            .as_deref()
            .map(normalize_reasoning_effort)
            .transpose()?
            .flatten(),
    };
    let messages = if let Some(chat_msgs) = &request.messages {
        chat_msgs
            .iter()
            .map(super::chat::request::ChatMessage::to_inference_message)
            .collect::<Result<Vec<_>, _>>()?
    } else if let Some(raw_input) = &request.input {
        let is_chat_array = raw_input.as_array().is_some_and(|arr| {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|item| item.get("role").is_some() && item.get("type").is_none())
        });
        if is_chat_array {
            if let Ok(chat_msgs) =
                serde_json::from_value::<Vec<super::chat::request::ChatMessage>>(raw_input.clone())
            {
                chat_msgs
                    .iter()
                    .map(super::chat::request::ChatMessage::to_inference_message)
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let parsed: ResponsesInput =
                    serde_json::from_value(raw_input.clone()).map_err(|e| e.to_string())?;
                responses_input_to_messages(&parsed, raw_input.as_array().map(Vec::as_slice))?
            }
        } else {
            let parsed: ResponsesInput =
                serde_json::from_value(raw_input.clone()).map_err(|e| e.to_string())?;
            responses_input_to_messages(&parsed, raw_input.as_array().map(Vec::as_slice))?
        }
    } else {
        return Err("Responses request requires 'input' or 'messages'".to_string());
    };
    if messages.is_empty() {
        return Err("Responses input must include at least one message".to_string());
    }

    let mut inference_request = InferenceRequest::new(model.model.clone(), messages);
    if let Some(instructions) = request.instructions.clone() {
        inference_request.system = Some(instructions);
    }
    if let Some(max_output_tokens) = request.max_output_tokens {
        if max_output_tokens < 1 {
            return Err("max_output_tokens must be at least 1.".to_string());
        }
        inference_request.max_tokens = Some(max_output_tokens as u32);
    }
    inference_request.temperature = request.temperature.map(|value| value as f32);
    inference_request.top_p = request.top_p.map(|value| value as f32);
    inference_request.top_k = request.top_k;
    inference_request.min_p = request.min_p;
    inference_request.frequency_penalty = request.frequency_penalty;
    inference_request.presence_penalty = request.presence_penalty;
    let tools = request
        .tools
        .as_ref()
        .map(|tools| parse_tools(tools))
        .transpose()?;
    inference_request.core_tools = tools;
    inference_request.tool_choice = request
        .tool_choice
        .as_ref()
        .map(parse_tool_choice)
        .transpose()?;
    inference_request.response_format = request.text.clone();
    inference_request.reasoning = request
        .reasoning
        .as_ref()
        .and_then(ReasoningValue::enabled)
        .or_else(|| Some(reasoning_effort.is_some()));
    inference_request.reasoning_effort = reasoning_effort;
    inference_request.task_name = request.task.clone();
    inference_request.top_logprobs = request.top_logprobs;
    inference_request.parallel_tool_calls = request.parallel_tool_calls;
    if model.model.auth_provider.as_deref() == Some("proxy-credits")
        && model.model.api_format == ApiFormat::ChatCompletions
    {
        let mut config = inference_request
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(tools) = &request.tools {
            config.insert(
                "tools".into(),
                Value::Array(
                    tools
                        .iter()
                        .map(|tool| {
                            let mut function = tool
                                .get("function")
                                .cloned()
                                .unwrap_or_else(|| tool.clone());
                            if let Some(fields) = function.as_object_mut() {
                                fields.remove("type");
                            }
                            json!({"type":"function", "function":function})
                        })
                        .collect(),
                ),
            );
        }
        if let Some(format) = request.text.as_ref().and_then(|text| text.get("format")) {
            config.insert(
                "response_format".into(),
                if format["type"] == "json_schema" {
                    let mut schema = format.clone();
                    schema.as_object_mut().map(|f| f.remove("type"));
                    json!({"type":"json_schema","json_schema":schema})
                } else {
                    format.clone()
                },
            );
        }
        if !config.is_empty() {
            inference_request.model.request_config = Some(Value::Object(config));
        }
    }
    if let Some(cache_control) = request.cache_control.as_ref().filter(|value| {
        !value.is_null()
            && crate::inference::anthropic_reasoning::is_anthropic_model(&model.model.name)
    }) {
        let mut config = inference_request
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        config.insert("cache_control".into(), cache_control.clone());
        inference_request.model.request_config = Some(Value::Object(config));
    }

    Ok(inference_request)
}

fn responses_input_to_messages(
    input: &ResponsesInput,
    raw_items: Option<&[Value]>,
) -> Result<Vec<Message>, String> {
    match input {
        ResponsesInput::Text(text) => Ok(vec![Message::user(text.clone())]),
        ResponsesInput::Items(items) => {
            let mut messages = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                let raw_is_error = raw_items
                    .and_then(|arr| arr.get(idx))
                    .and_then(|v| v.get("is_error"))
                    .and_then(Value::as_bool);
                match item {
                    ResponseInputItem::Message {
                        role,
                        content,
                        tool_calls,
                        tool_call_id,
                    } => {
                        let normalized_role = role.trim().to_ascii_lowercase();
                        if normalized_role == "tool" {
                            let call_id = tool_call_id.as_deref().ok_or_else(|| {
                                "tool messages must include tool_call_id".to_string()
                            })?;
                            let blocks =
                                tool_output_value_to_blocks(call_id, content, raw_is_error)?;
                            messages.push(Message {
                                role: Role::User,
                                name: None,
                                reasoning_content: None,
                                content: blocks,
                            });
                            continue;
                        }

                        let mut content_blocks = response_content_to_blocks(content)?;
                        if let Some(tool_calls) = tool_calls {
                            for tool_call in tool_calls {
                                if let Some(block) = tool_call_to_block(tool_call)? {
                                    content_blocks.push(block);
                                }
                            }
                        }
                        let role = parse_role(role)?;
                        append_assistant_history(
                            &mut messages,
                            Message {
                                role,
                                name: None,
                                reasoning_content: None,
                                content: content_blocks,
                            },
                        );
                    }
                    ResponseInputItem::FunctionCall {
                        call_id,
                        name,
                        arguments,
                    } => {
                        append_assistant_history(
                            &mut messages,
                            Message {
                                role: Role::Assistant,
                                name: None,
                                reasoning_content: None,
                                content: vec![ContentBlock::ToolUse {
                                    id: call_id.clone(),
                                    name: name.clone(),
                                    input: parse_tool_input_object(arguments),
                                    provider_metadata: None,
                                }],
                            },
                        );
                    }
                    ResponseInputItem::FunctionCallOutput { call_id, output } => {
                        let blocks = match output {
                            FunctionCallOutputContent::Text(text) => tool_output_value_to_blocks(
                                call_id,
                                &Value::String(text.clone()),
                                raw_is_error,
                            )?,
                            FunctionCallOutputContent::Content(parts) => {
                                tool_output_value_to_blocks(
                                    call_id,
                                    &Value::Array(parts.clone()),
                                    raw_is_error,
                                )?
                            }
                        };
                        messages.push(Message {
                            role: Role::User,
                            name: None,
                            reasoning_content: None,
                            content: blocks,
                        });
                    }
                    ResponseInputItem::Reasoning {
                        summary,
                        content,
                        provider_metadata,
                        ..
                    } => {
                        let blocks =
                            crate::inference::provider_reasoning_blocks(provider_metadata.as_ref())
                                .map_err(|error| error.to_string())?;
                        let text = summary
                            .iter()
                            .flatten()
                            .chain(content.iter().flatten())
                            .filter_map(|item| item.get("text").and_then(Value::as_str))
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n");
                        let reasoning_content = (!text.is_empty()).then_some(text);
                        if blocks.is_empty() && reasoning_content.is_none() {
                            continue;
                        }
                        append_assistant_history(
                            &mut messages,
                            Message {
                                role: Role::Assistant,
                                name: None,
                                reasoning_content,
                                content: blocks,
                            },
                        );
                    }
                    // This surface does not carry a record to the engine; the turn
                    // renders from the text items that follow it.
                    ResponseInputItem::Generation { .. } => {}
                }
            }
            Ok(messages)
        }
    }
}

fn append_assistant_history(messages: &mut Vec<Message>, message: Message) {
    if message.role == Role::Assistant
        && let Some(previous) = messages.last_mut().filter(|previous| {
            previous.role == Role::Assistant
                && (previous.reasoning_content.is_some()
                    || previous
                        .content
                        .iter()
                        .any(|block| matches!(block, ContentBlock::ProviderReasoning { .. })))
        })
    {
        if previous.reasoning_content.is_none() {
            previous.reasoning_content = message.reasoning_content;
        }
        previous.content.extend(message.content);
        return;
    }
    messages.push(message);
}

pub(crate) fn response_event_payload(event: ResponseEvent) -> Result<Value, serde_json::Error> {
    match event {
        ResponseEvent::ResponseCreated(payload) => add_event_type("response.created", payload),
        ResponseEvent::ResponseInProgress(payload) => {
            add_event_type("response.in_progress", payload)
        }
        ResponseEvent::ResponseCompleted(payload) => add_event_type("response.completed", payload),
        ResponseEvent::ResponseFailed(payload) => add_event_type("response.failed", payload),
        ResponseEvent::ResponseIncomplete(payload) => {
            add_event_type("response.incomplete", payload)
        }
        ResponseEvent::OutputItemAdded(payload) => {
            add_event_type("response.output_item.added", payload)
        }
        ResponseEvent::OutputItemDone(payload) => {
            add_event_type("response.output_item.done", payload)
        }
        ResponseEvent::ContentPartAdded(payload) => {
            add_event_type("response.content_part.added", payload)
        }
        ResponseEvent::ContentPartDone(payload) => {
            add_event_type("response.content_part.done", payload)
        }
        ResponseEvent::OutputTextDelta(payload) => {
            add_event_type("response.output_text.delta", payload)
        }
        ResponseEvent::OutputTextDone(payload) => {
            add_event_type("response.output_text.done", payload)
        }
        ResponseEvent::OutputToken(payload) => add_event_type("response.output_token", payload),
        ResponseEvent::FunctionCallArgumentsDelta(payload) => {
            add_event_type("response.function_call_arguments.delta", payload)
        }
        ResponseEvent::FunctionCallArgumentsDone(payload) => {
            add_event_type("response.function_call_arguments.done", payload)
        }
        ResponseEvent::ReasoningDelta(payload) => {
            add_event_type("response.reasoning.delta", payload)
        }
        ResponseEvent::ReasoningDone(payload) => add_event_type("response.reasoning.done", payload),
        ResponseEvent::ReasoningSummaryTextDelta(payload) => {
            add_event_type("response.reasoning_summary_text.delta", payload)
        }
        ResponseEvent::ReasoningSummaryTextDone(payload) => {
            add_event_type("response.reasoning_summary_text.done", payload)
        }
        ResponseEvent::Error(payload) => {
            let status = crate::inference::InferenceError::sse_status_from_error_type(
                &payload.error.error_type,
            )
            .and_then(|code| StatusCode::from_u16(code).ok());
            let mut value = add_event_type("error", payload)?;
            if let Some(status) = status {
                let code = json!(status.as_u16());
                if let Some(error_obj) = value.get_mut("error").and_then(Value::as_object_mut) {
                    error_obj.insert("status".to_string(), code.clone());
                }
                if let Some(object) = value.as_object_mut() {
                    object.insert("status".to_string(), code);
                }
            }
            Ok(value)
        }
        ResponseEvent::Done => Ok(json!({ "type": "done" })),
    }
}

fn add_event_type<T: serde::Serialize>(
    event_type: &str,
    payload: T,
) -> Result<Value, serde_json::Error> {
    let mut value = serde_json::to_value(payload)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("type".to_string(), Value::String(event_type.to_string()));
    }
    Ok(value)
}
