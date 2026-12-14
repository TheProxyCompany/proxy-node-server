//! Native Google Gemini `/v1beta/models` HTTP ingress for `/inference`.
//!
//! Serves `GET /v1beta/models`, `GET /v1beta/models/{*rest}`, and
//! `POST /v1beta/models/{*rest}` (`:generateContent` and `:streamGenerateContent`
//! with `?alt=sse` SSE or progressive JSON-array streaming) directly over
//! `InferenceHttpBackend` and `generate_content` with zero Chat Completions translation.

#![allow(unused_imports)]
pub mod rest;

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;

use crate::inference::responses_wire::{
    OutputStatus, ResponseEvent, ResponseObject, ResponseOutputItem, ResponseSnapshot,
    ResponseUsage,
};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::sse::Event;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::inference::ApiFormat;
use crate::inference::http::backend::ListedModel;
use crate::inference::http::json::{CancelOnDisconnect, open_stream_within_header_grace};
use crate::inference::http::{BackendError, InferenceHttpState, ModelResolution, ReadyModel};

#[path = "../generate_content_parse.rs"]
mod parse;
use parse::{
    build_inference_request, extract_seat_token, normalize_model_path_segment, parse_gemini_query,
};

pub(super) async fn handle_list_models(State(state): State<Arc<InferenceHttpState>>) -> Response {
    match state.backend.list_gemini_models().await {
        Ok(models) => Json(json!({
            "models": models.iter().map(gemini_model_entry).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(error) => map_gemini_backend_error(error),
    }
}

pub(super) async fn handle_get_model(
    Path(rest): Path<String>,
    State(state): State<Arc<InferenceHttpState>>,
) -> Response {
    let raw = rest.trim().trim_start_matches('/');
    let target = raw.strip_prefix("models/").unwrap_or(raw).trim();
    if target.is_empty() {
        return gemini_error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "Model name must not be empty",
        );
    }
    match state.backend.list_gemini_models().await {
        Ok(models) => {
            if let Some(found) = models.iter().find(|m| {
                let id = m.id.strip_prefix("models/").unwrap_or(m.id.as_str());
                id.eq_ignore_ascii_case(target)
                    || m.canonical_id.eq_ignore_ascii_case(target)
                    || m.id.eq_ignore_ascii_case(raw)
            }) {
                return Json(gemini_model_entry(found)).into_response();
            }
            match state
                .backend
                .resolve_model(target, ApiFormat::GenerateContent)
                .await
            {
                Ok(ModelResolution::Ready(ready)) => {
                    let clean = ready
                        .requested_id
                        .strip_prefix("models/")
                        .unwrap_or(ready.requested_id.as_str());
                    Json(json!({
                        "name": format!("models/{clean}"),
                        "baseModelId": clean,
                        "version": "1",
                        "displayName": clean,
                        "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
                    }))
                    .into_response()
                }
                Ok(ModelResolution::Pending { canonical_id, .. }) => Json(json!({
                    "name": format!("models/{canonical_id}"),
                    "baseModelId": canonical_id,
                    "version": "1",
                    "displayName": canonical_id,
                    "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
                }))
                .into_response(),
                Err(_) => gemini_error_response(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    format!("models/{target} is not found for API version v1beta"),
                ),
            }
        }
        Err(error) => map_gemini_backend_error(error),
    }
}

pub(super) async fn handle_model_action(
    Path(rest): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    State(state): State<Arc<InferenceHttpState>>,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let trimmed_rest = rest.trim().trim_start_matches('/');
    let Some((raw_model, action)) = trimmed_rest.rsplit_once(':') else {
        return gemini_error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "Gemini endpoint path must end with :generateContent or :streamGenerateContent",
        );
    };
    let is_stream = match action.trim() {
        "generateContent" => false,
        "streamGenerateContent" => true,
        other => {
            return gemini_error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("Unsupported Gemini model method '{other}'"),
            );
        }
    };

    let body = match payload {
        Ok(Json(val)) => val,
        Err(err) => {
            return gemini_error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_ARGUMENT",
                err.body_text(),
            );
        }
    };
    if !body.is_object() {
        return gemini_error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "Request payload must be a JSON object",
        );
    }

    let (wants_sse, query_key) = parse_gemini_query(uri.query(), &headers);
    let seat_token = extract_seat_token(&headers, query_key.as_deref());
    let seat_participant = seat_token
        .as_deref()
        .and_then(crate::inference::seat_usage::participant_for_token);

    let normalized_model = normalize_model_path_segment(raw_model);
    if normalized_model.is_empty() {
        return gemini_error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "Model identifier in path is required",
        );
    }

    let model = match resolve_gemini_ready_model(state.as_ref(), normalized_model, seat_participant)
        .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let inference_request = match build_inference_request(&model, &body) {
        Ok(req) => req,
        Err(msg) => {
            return gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg);
        }
    };

    state
        .backend
        .record_seat_wire_composition(seat_participant, &inference_request);

    let response_model_name = normalized_model
        .strip_prefix(crate::inference::proxy_credits::MODEL_PREFIX)
        .unwrap_or(normalized_model)
        .strip_prefix("models/")
        .unwrap_or(normalized_model)
        .to_string();

    if !is_stream {
        let result = state
            .backend
            .complete(inference_request)
            .await
            .and_then(|response| {
                if let (Some(token), Some(usage)) = (seat_token.as_deref(), response.usage.as_ref())
                {
                    crate::inference::http::chat::record_seat_usage(token, usage);
                }
                if response.status == OutputStatus::Failed {
                    return Err(match response.error {
                        Some(error) => crate::inference::InferenceError::from_stream_error(
                            &error.code,
                            error.message,
                        )
                        .into(),
                        None => {
                            BackendError::BackendUnavailable("Upstream inference failed".into())
                        }
                    });
                }
                Ok(build_generate_content_response(
                    &response_model_name,
                    &response,
                ))
            });
        return match result {
            Ok(payload) => Json(payload).into_response(),
            Err(error) => {
                if let Some(token) = seat_token.as_deref() {
                    crate::inference::seat_usage::record_error(token, &error.to_string());
                }
                map_gemini_backend_error(error)
            }
        };
    }

    let backend = Arc::clone(&state.backend);
    let open_model_label = response_model_name.clone();
    let open_state = match open_stream_within_header_grace(
        Box::pin(async move {
            let mut stream = backend.stream(inference_request).await?;
            let disconnect_guard = CancelOnDisconnect::new(stream.take_cancel());
            Ok((stream, disconnect_guard))
        }),
        "/v1beta/models/:streamGenerateContent",
        &open_model_label,
    )
    .await
    {
        Ok(open_state) => open_state,
        Err(error) => {
            if let Some(token) = seat_token.as_deref() {
                crate::inference::seat_usage::record_error(token, &error.to_string());
            }
            return map_gemini_backend_error(error);
        }
    };

    if wants_sse {
        let sse_stream = async_stream::stream! {
            let (mut source, mut disconnect_guard) = match open_state.finish().await {
                Ok(pair) => pair,
                Err(error) => {
                    let message = error.to_string();
                    if let Some(token) = seat_token.as_deref() {
                        crate::inference::seat_usage::record_error(token, &message);
                    }
                    let (code, status) = gemini_code_and_status_for_backend(&error);
                    let err_json = gemini_error_payload(code.as_u16(), status, &message);
                    yield Ok::<_, Infallible>(Event::default().data(err_json.to_string()));
                    return;
                }
            };
            let mut adapter = GeminiStreamAdapter::new(response_model_name);
            while let Some(next_item) = source.next().await {
                match next_item {
                    Ok(event) => {
                        record_event_seat_usage(seat_token.as_deref(), &event);
                        if matches!(event, ResponseEvent::Done) {
                            break;
                        }
                        for chunk in adapter.push(event) {
                            yield Ok::<_, Infallible>(Event::default().data(chunk.to_string()));
                        }
                    }
                    Err(err) => {
                        let backend_err = BackendError::from(err);
                        let message = backend_err.to_string();
                        if let Some(token) = seat_token.as_deref() {
                            crate::inference::seat_usage::record_error(token, &message);
                        }
                        adapter.mark_terminal();
                        let (code, status) = gemini_code_and_status_for_backend(&backend_err);
                        let err_json = gemini_error_payload(code.as_u16(), status, &message);
                        yield Ok::<_, Infallible>(Event::default().data(err_json.to_string()));
                        break;
                    }
                }
            }
            for chunk in adapter.finish() {
                if let (Some(token), Some(msg)) = (
                    seat_token.as_deref(),
                    chunk.pointer("/error/message").and_then(Value::as_str),
                ) {
                    crate::inference::seat_usage::record_error(token, msg);
                }
                yield Ok::<_, Infallible>(Event::default().data(chunk.to_string()));
            }
            disconnect_guard.disarm();
        };
        return crate::inference::http::json::boxed_sse(sse_stream).into_response();
    }

    let json_array_stream = async_stream::stream! {
        let (mut source, mut disconnect_guard) = match open_state.finish().await {
            Ok(pair) => pair,
            Err(error) => {
                let message = error.to_string();
                if let Some(token) = seat_token.as_deref() {
                    crate::inference::seat_usage::record_error(token, &message);
                }
                let (code, status) = gemini_code_and_status_for_backend(&error);
                let err_json = gemini_error_payload(code.as_u16(), status, &message);
                yield Ok::<Bytes, Infallible>(Bytes::from(format!("[{err_json}]")));
                return;
            }
        };
        yield Ok::<Bytes, Infallible>(Bytes::from_static(b"["));
        let mut first = true;
        let mut adapter = GeminiStreamAdapter::new(response_model_name);
        while let Some(next_item) = source.next().await {
            match next_item {
                Ok(event) => {
                    record_event_seat_usage(seat_token.as_deref(), &event);
                    if matches!(event, ResponseEvent::Done) {
                        break;
                    }
                    for chunk in adapter.push(event) {
                        let serialized = if first {
                            first = false;
                            chunk.to_string()
                        } else {
                            format!(",{chunk}")
                        };
                        yield Ok::<Bytes, Infallible>(Bytes::from(serialized));
                    }
                }
                Err(err) => {
                    let backend_err = BackendError::from(err);
                    let message = backend_err.to_string();
                    if let Some(token) = seat_token.as_deref() {
                        crate::inference::seat_usage::record_error(token, &message);
                    }
                    adapter.mark_terminal();
                    let (code, status) = gemini_code_and_status_for_backend(&backend_err);
                    let err_json = gemini_error_payload(code.as_u16(), status, &message);
                    let serialized = if first {
                        first = false;
                        err_json.to_string()
                    } else {
                        format!(",{err_json}")
                    };
                    yield Ok::<Bytes, Infallible>(Bytes::from(serialized));
                    break;
                }
            }
        }
        for chunk in adapter.finish() {
            if let (Some(token), Some(msg)) = (
                seat_token.as_deref(),
                chunk.pointer("/error/message").and_then(Value::as_str),
            ) {
                crate::inference::seat_usage::record_error(token, msg);
            }
            let serialized = if first {
                first = false;
                chunk.to_string()
            } else {
                format!(",{chunk}")
            };
            yield Ok::<Bytes, Infallible>(Bytes::from(serialized));
        }
        yield Ok::<Bytes, Infallible>(Bytes::from_static(b"]"));
        disconnect_guard.disarm();
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(json_array_stream),
    )
        .into_response()
}

pub fn gemini_model_entry(model: &ListedModel) -> Value {
    let clean = model
        .id
        .strip_prefix("models/")
        .unwrap_or(model.id.as_str());
    let display = model
        .metadata
        .get("display_name")
        .map(String::as_str)
        .unwrap_or(clean);
    json!({
        "name": format!("models/{clean}"),
        "baseModelId": clean,
        "version": "1",
        "displayName": display,
        "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
    })
}

pub async fn resolve_gemini_ready_model(
    state: &InferenceHttpState,
    requested_model: &str,
    seat_participant: Option<&str>,
) -> Result<ReadyModel, Response> {
    match state
        .backend
        .resolve_model_for_seat(
            requested_model,
            ApiFormat::GenerateContent,
            seat_participant,
        )
        .await
    {
        Ok(ModelResolution::Ready(model)) => Ok(model),
        Ok(ModelResolution::Pending {
            canonical_id,
            status,
        }) => {
            let progress = state
                .backend
                .model_status(canonical_id.as_str())
                .await
                .ok()
                .and_then(|payload| payload.progress);
            Err(crate::inference::http::pending_model_response(
                canonical_id.as_str(),
                status,
                progress,
            ))
        }
        Err(error) => Err(map_gemini_backend_error(error)),
    }
}

pub(crate) use rest::*;
