//! SSE streaming for /v1/completions: text_completion delta chunks, optional
//! prompt_progress chunks, and a terminating [DONE] event.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_stream::stream;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;

use crate::inference::http::json::{CancelOnDisconnect, boxed_sse, sse_data_event, sse_json_event};
use crate::inference::http::progress::completion_progress_event;
use crate::inference::http::{BackendError, InferenceHttpState, map_backend_error};
use crate::inference::{InferenceRequest, ResponseEvent};

#[derive(Debug, Clone, Serialize)]
struct CompletionStreamChoice {
    index: usize,
    text: String,
    finish_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct CompletionStreamChunk {
    id: String,
    object: &'static str,
    created: i64,
    model: String,
    choices: Vec<CompletionStreamChoice>,
}

fn completion_chunk_event(
    completion_id: &str,
    created: i64,
    model: &str,
    index: usize,
    text: &str,
    finish_reason: Option<String>,
) -> axum::response::sse::Event {
    let chunk = CompletionStreamChunk {
        id: completion_id.to_string(),
        object: "text_completion",
        created,
        model: model.to_string(),
        choices: vec![CompletionStreamChoice {
            index,
            text: text.to_string(),
            finish_reason,
        }],
    };
    sse_json_event("message", &chunk).expect("serialize text_completion chunk")
}

fn completion_error_event(message: &str) -> axum::response::sse::Event {
    sse_json_event("message", &json!({ "error": { "message": message } }))
        .expect("serialize completion stream error")
}

pub(crate) async fn stream_completions(
    state: Arc<InferenceHttpState>,
    requested_model: String,
    inference_requests: Vec<InferenceRequest>,
    return_progress: bool,
    candidates: usize,
) -> Response {
    let mut indexed_streams = Vec::with_capacity(inference_requests.len());
    for (index, inference_request) in inference_requests.into_iter().enumerate() {
        match state.backend.stream(inference_request).await {
            Ok(mut inference_stream) => {
                let disconnect_guard = CancelOnDisconnect::new(inference_stream.take_cancel());
                indexed_streams.push((index, inference_stream, disconnect_guard));
            }
            Err(error) => return map_backend_error(error),
        }
    }

    let completion_id = format!("cmpl-{}", uuid::Uuid::new_v4().simple());
    let created_at = chrono::Utc::now().timestamp();
    let event_stream = stream! {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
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
                            }
                        },
                    };
                    if tx.send((index, result)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tx);

        let mut completed = BTreeSet::new();
        while let Some((index, result)) = rx.recv().await {
            let event = match result {
                Ok(event) => event,
                Err(error) => {
                    let backend_error = BackendError::from(error);
                    yield Ok(completion_error_event(&backend_error.to_string()));
                    break;
                }
            };
            let choice_index = index * candidates;
            match event {
                ResponseEvent::PromptProgress(payload) => {
                    if return_progress {
                        yield Ok(completion_progress_event(
                            &completion_id,
                            created_at,
                            &requested_model,
                            &payload,
                        ));
                    }
                }
                ResponseEvent::OutputTextDelta(payload) => {
                    yield Ok(completion_chunk_event(
                        &completion_id,
                        created_at,
                        &requested_model,
                        choice_index,
                        &payload.delta,
                        None,
                    ));
                }
                ResponseEvent::ResponseCompleted(payload) => {
                    if completed.insert(index) {
                        let finish = crate::inference::http::chat::finish_reason_for_output(
                            &payload.response.output,
                            payload.response.status,
                            None,
                        );
                        yield Ok(completion_chunk_event(
                            &completion_id,
                            created_at,
                            &requested_model,
                            choice_index,
                            "",
                            Some(finish),
                        ));
                    }
                }
                ResponseEvent::ResponseIncomplete(payload) => {
                    let reason = payload
                        .response
                        .incomplete_details
                        .as_ref()
                        .map(|details| details.reason.as_str());
                    if crate::inference::http::responses::abnormal_incomplete(reason) {
                        yield Ok(completion_error_event(
                            &crate::inference::http::responses::incomplete_message(reason),
                        ));
                        break;
                    }
                    if completed.insert(index) {
                        yield Ok(completion_chunk_event(
                            &completion_id,
                            created_at,
                            &requested_model,
                            choice_index,
                            "",
                            Some(reason.unwrap_or("length").to_string()),
                        ));
                    }
                }
                ResponseEvent::ResponseFailed(_) => {
                    yield Ok(completion_error_event(
                        "Model inference failed without an error detail.",
                    ));
                    break;
                }
                ResponseEvent::Error(payload) => {
                    yield Ok(completion_error_event(&payload.error.message));
                    break;
                }
                _ => {}
            }
        }
        yield Ok(sse_data_event("[DONE]"));
    };

    boxed_sse(event_stream).into_response()
}
