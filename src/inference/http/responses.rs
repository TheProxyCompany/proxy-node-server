use std::collections::HashMap;
use std::sync::Arc;

use crate::inference::responses_wire::{NativeResponses, TranslatedStreamRewriter};
use crate::inference::{
    ApiFormat, InferenceRequest, ModelId, OutputStatus, ResponseEvent, ResponseObject, RouteError,
};
use async_stream::stream;
use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::InferenceHttpState;
use super::json::{CancelOnDisconnect, open_stream_within_header_grace, stream_error_kind};

#[path = "responses_parse.rs"]
pub(in crate::inference::http) mod parse;
use parse::{normalize_reasoning_effort, parse_text_format, parse_tools_and_choice};
mod request;
use request::build_inference_request;
mod chat_input;
mod input;
mod output;
pub(super) use output::{
    abnormal_incomplete, failed_response, incomplete_message, response_failure_message,
};
use output::{build_responses_choice, responses_error_event};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReasoningValue {
    Bool(bool),
    Effort(String),
    Object {
        effort: Option<String>,
        #[serde(flatten)]
        fields: Map<String, Value>,
    },
}

impl ReasoningValue {
    fn normalized_effort(&self) -> Result<Option<String>, String> {
        match self {
            Self::Bool(false) => Ok(None),
            Self::Bool(true) => Ok(Some("medium".to_string())),
            Self::Effort(value) => normalize_reasoning_effort(value),
            Self::Object { effort, .. } => effort
                .as_deref()
                .map(normalize_reasoning_effort)
                .transpose()
                .map(Option::flatten),
        }
    }

    fn enabled(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::Effort(_) | Self::Object { .. } => Some(true),
        }
    }

    fn as_response_value(&self) -> Result<Option<Value>, String> {
        let effort = self.normalized_effort()?;
        if let Self::Object { fields, .. } = self {
            let mut fields = fields.clone();
            if let Some(effort) = effort {
                fields.insert("effort".into(), json!(effort));
            }
            return Ok(Some(Value::Object(fields)));
        }
        Ok(effort.map(|effort| json!({ "effort": effort })))
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct ResponsesRequestBody {
    model: String,
    #[serde(default)]
    input: Option<Value>,
    #[serde(default)]
    messages: Option<Vec<Value>>,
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
    prompt_cache_key: Option<String>,
    #[serde(default)]
    background: Option<bool>,
    #[serde(default)]
    cache_control: Option<Value>,
}

enum TerminalAccounting {
    Succeeded {
        usage: Option<crate::inference::responses_wire::ResponseUsage>,
    },
    Failed {
        usage: Option<crate::inference::responses_wire::ResponseUsage>,
        error_message: String,
    },
    Broken {
        error_message: String,
    },
}

fn record_terminal_accounting(seat: &super::SeatStream, outcome: &TerminalAccounting) {
    let (usage, error_message) = match outcome {
        TerminalAccounting::Succeeded { usage } => (usage, None),
        TerminalAccounting::Failed {
            usage,
            error_message,
        } => (usage, Some(error_message)),
        TerminalAccounting::Broken { error_message } => (&None, Some(error_message)),
    };
    if let Some(usage) = usage {
        seat.record_usage(usage);
    }
    if let Some(error_message) = error_message {
        seat.record_error(error_message);
    }
}

pub(super) async fn handle_response_request(
    State(state): State<Arc<InferenceHttpState>>,
    headers: axum::http::HeaderMap,
    payload: Result<Json<ResponsesRequestBody>, JsonRejection>,
) -> Response {
    let seat_req = super::SeatRequest::from_headers(&headers);
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let model = match super::require_ready_model(
        state.as_ref(),
        request.model.as_str(),
        ApiFormat::Responses,
        seat_req.participant(),
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let mut inference_request = match build_inference_request(&model, &request) {
        Ok(inference_request) => inference_request,
        Err(message) => return super::json_detail_response(StatusCode::BAD_REQUEST, message),
    };

    inference_request.seat_participant = seat_req.participant().map(str::to_owned);
    state
        .backend
        .record_seat_wire_composition(seat_req.participant(), &inference_request);

    let tool_registry = inference_request
        .native_responses
        .as_deref()
        .map(|n| n.tool_registry.clone())
        .unwrap_or_default();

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
                seat_req.record_error(&error);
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
                    seat_req.record_error(&error);
                    yield Ok(responses_error_event(
                        stream_error_kind(&error),
                        error.sse_status_code(),
                        &error.to_string(),
                        error.routes(),
                    ));
                    return;
                }
            };
            let seat = seat_req.into_stream(&inference_stream);

            let mut relaying_native = false;
            let mut rewriter = TranslatedStreamRewriter::new(tool_registry);
            let mut terminal: Option<TerminalAccounting> = None;

            while let Some(result) = inference_stream.next_frame().await {
                let frame = match result {
                    Ok(event) => event,
                    Err(error) => {
                        let message = error.to_string();
                        let backend_error = super::BackendError::from(error);
                        let error_type = stream_error_kind(&backend_error);
                        terminal = Some(TerminalAccounting::Broken {
                            error_message: message.clone(),
                        });
                        yield Ok(responses_error_event(
                            error_type,
                            backend_error.sse_status_code(),
                            &message,
                            seat.routes(),
                        ));
                        break;
                    }
                };

                match &frame.event {
                    Some(ResponseEvent::ResponseCompleted(payload)) => {
                        terminal = Some(TerminalAccounting::Succeeded {
                            usage: payload.response.usage.clone(),
                        });
                    }
                    Some(event @ ResponseEvent::ResponseIncomplete(payload)) if output::failed_event(event) => {
                        terminal = Some(TerminalAccounting::Failed {
                            usage: payload.response.usage.clone(),
                            error_message: output::incomplete_message(payload.response.incomplete_details.as_ref().map(|d| d.reason.as_str())),
                        });
                    }
                    Some(ResponseEvent::ResponseIncomplete(payload)) => {
                        terminal = Some(TerminalAccounting::Succeeded {
                            usage: payload.response.usage.clone(),
                        });
                    }
                    Some(ResponseEvent::ResponseFailed(payload)) => {
                        let wire_msg = frame
                            .wire
                            .as_ref()
                            .and_then(|(_, raw)| serde_json::from_str::<Value>(raw).ok())
                            .and_then(|v| {
                                v.pointer("/response/error/message")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                            });
                        terminal = Some(TerminalAccounting::Failed {
                            usage: payload.response.usage.clone(),
                            error_message: wire_msg
                                .unwrap_or_else(|| "Response failed".to_string()),
                        });
                    }
                    Some(ResponseEvent::Error(payload)) if payload.usage.is_some() => {
                        terminal = Some(TerminalAccounting::Failed {
                            usage: payload.usage.clone(), error_message: payload.error.message.clone(),
                        });
                    }
                    Some(ResponseEvent::Error(payload)) => match &mut terminal {
                        Some(TerminalAccounting::Failed { error_message, .. })
                        | Some(TerminalAccounting::Broken { error_message }) => {
                            *error_message = payload.error.message.clone();
                        }
                        None => {
                            terminal = Some(TerminalAccounting::Broken {
                                error_message: payload.error.message.clone(),
                            });
                        }
                        Some(TerminalAccounting::Succeeded { .. }) => {}
                    },
                    _ => {}
                }

                if let Some((kind, data)) = frame.wire {
                    relaying_native = true;
                    let is_error = frame.event.as_ref().is_some_and(output::failed_event);
                    let out = is_error
                        .then(|| output::annotate_wire_error(&data, seat.routes()))
                        .flatten();
                    let mut sse = super::sse_data_event(out.as_deref().unwrap_or(&data));
                    if !kind.is_empty() {
                        sse = sse.event(kind);
                    }
                    yield Ok(sse);
                    if data == "[DONE]" {
                        break;
                    }
                    continue;
                }
                if relaying_native {
                    continue;
                }
                let Some(event) = frame.event else {
                    continue;
                };
                if matches!(event, ResponseEvent::Done) {
                    yield Ok(super::sse_data_event("[DONE]"));
                    break;
                }

                let event_name = event.event_type().to_string();
                let failed = output::failed_event(&event);
                match response_event_payload(event) {
                    Ok(mut payload) => {
                        if failed {
                            output::annotate_error(&mut payload, seat.routes());
                        }
                        let mut failed_serialize = false;
                        for (out_name, out_payload) in rewriter.transform(event_name, payload) {
                            match super::sse_json_event(out_name.as_str(), &out_payload) {
                                Ok(sse) => yield Ok(sse),
                                Err(_) => {
                                    failed_serialize = true;
                                    break;
                                }
                            }
                        }
                        if failed_serialize {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            let final_outcome = match terminal {
                Some(outcome) => outcome,
                None => {
                    let message = "Stream ended without terminal response snapshot".to_string();
                    yield Ok(responses_error_event(
                        "server_error",
                        Some(StatusCode::BAD_GATEWAY),
                        &message,
                        seat.routes(),
                    ));
                    TerminalAccounting::Broken {
                        error_message: message,
                    }
                }
            };
            record_terminal_accounting(&seat, &final_outcome);
            disconnect_guard.disarm();
        };

        return super::json::boxed_sse(event_stream).into_response();
    }

    let stream = match state.backend.stream(inference_request).await {
        Ok(stream) => stream,
        Err(error) => {
            seat_req.record_error(&error);
            return super::map_backend_error(error);
        }
    };
    let seat = seat_req.clone().into_stream(&stream);
    match stream.collect_with_wire().await {
        Ok((response, native)) => {
            let outcome = if output::failed_response(&response) {
                TerminalAccounting::Failed {
                    usage: response.usage.clone(),
                    error_message: output::response_failure_message(&response),
                }
            } else {
                TerminalAccounting::Succeeded {
                    usage: response.usage.clone(),
                }
            };
            record_terminal_accounting(&seat, &outcome);

            if let Some(mut payload) = native {
                let choice = build_responses_choice(&response, &payload["output"]);
                payload["choices"] = json!([choice]);
                if output::failed_response(&response) {
                    output::annotate_error(&mut payload, seat.routes());
                }
                return Json(payload).into_response();
            }
            let mut payload = serde_json::to_value(&response)
                .unwrap_or_else(|_| json!({ "detail": "Failed to serialize response." }));
            tool_registry.rewrite_response_output_array(&mut payload["output"]);
            let choice = build_responses_choice(&response, &payload["output"]);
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
            if output::failed_response(&response) {
                output::annotate_error(&mut payload, seat.routes());
            }
            Json(payload).into_response()
        }
        Err(error) => {
            let routes = seat.routes().to_vec();
            let error = super::BackendError::from(RouteError { error, routes });
            seat_req.record_error(&error);
            super::map_backend_error(error)
        }
    }
}

pub(crate) use output::response_event_payload;
