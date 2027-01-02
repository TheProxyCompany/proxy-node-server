//! `/inference/v1/*` unified HTTP gateway (OpenAI Responses, Chat Completions,
//! Legacy Completions, Embeddings, Anthropic Messages, Google Gemini `v1beta`,
//! and `/v1/models`) backed by [`InferenceHttpBackend`].

pub mod backend;
pub mod chat;
pub mod completions;
pub mod embeddings;
pub mod generate_content;
pub mod json;
pub mod messages;
pub mod models;
pub mod responses;

use std::sync::Arc;

use axum::response::IntoResponse;
use axum::{Router, http::StatusCode, routing::get, routing::post};
use serde_json::json;

use crate::inference::{InferenceStream, RouteFailure};

pub use backend::{
    BackendError, InferenceHttpBackend, ListedModel, ModelResolution, ModelStatusPayload,
    ReadyModel,
};
pub use json::{json_detail_response, parse_json_body, sse_data_event, sse_json_event};

pub struct InferenceHttpState {
    pub backend: Arc<dyn InferenceHttpBackend>,
}

impl InferenceHttpState {
    pub fn new(backend: Arc<dyn InferenceHttpBackend>) -> Self {
        Self { backend }
    }
}

pub fn router(state: Arc<InferenceHttpState>) -> Router {
    let extra = state.backend.extra_routes(Arc::clone(&state));
    Router::new()
        .route("/v1/responses", post(responses::handle_response_request))
        .route("/v1/messages", post(messages::handle_message_request))
        .route("/v1beta/models", get(generate_content::handle_list_models))
        .route(
            "/v1beta/models/{*rest}",
            get(generate_content::handle_get_model).post(generate_content::handle_model_action),
        )
        .route(
            "/v1/chat/completions",
            post(chat::handle_completion_request),
        )
        .route(
            "/v1/completions",
            post(completions::handle_completion_request),
        )
        .route(
            "/v1/embeddings",
            post(embeddings::handle_embeddings_request),
        )
        .route("/v1/models", get(models::list_models))
        .route(
            "/v1/models/{model_id}/status",
            get(models::get_model_status),
        )
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(state)
        .merge(extra)
}

pub fn map_backend_error(error: BackendError) -> axum::response::Response {
    let status = error.status_code();
    let message = error.to_string();
    let mut body = json!({ "detail": message });
    if !error.routes().is_empty() {
        let kind = json::stream_error_kind(&error);
        let mut routed = json!({ "type": kind, "message": message, "status": status.as_u16() });
        json::name_routes(&mut routed, error.routes());
        body["error"] = routed;
    }
    (status, axum::Json(body)).into_response()
}

/// Seat attribution captured at HTTP request admission so late completions or errors
/// from an abandoned turn cannot cross into a newer turn on the same seat.
fn affinity_slug(raw: &str) -> Option<String> {
    let mut slug = String::with_capacity(raw.len());
    let mut sep = false;
    for ch in raw.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}') {
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            if sep && !slug.is_empty() {
                slug.push('-');
            }
            slug.push(ch.to_ascii_lowercase());
            sep = false;
        } else if !slug.is_empty() {
            sep = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[derive(Clone, Debug, Default)]
pub struct SeatRequest {
    token: Option<String>,
    origin_turn: Option<String>,
    affinity_participant: Option<String>,
}

impl SeatRequest {
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_string);
        Self::from_headers_with_token(headers, token)
    }

    pub fn from_headers_with_token(headers: &axum::http::HeaderMap, token: Option<String>) -> Self {
        let mut req = Self::from_token(token);
        if req.participant().is_none() {
            req.affinity_participant = headers
                .get("x-session-affinity")
                .and_then(|v| v.to_str().ok())
                .and_then(affinity_slug)
                .map(|slug| format!("proxy.direct.{slug}:{slug}"));
        }
        req
    }

    pub fn from_token(token: Option<String>) -> Self {
        let origin_turn = token
            .as_deref()
            .and_then(crate::inference::seat_usage::participant_for_token)
            .and_then(crate::inference::seat_usage::current_active_turn);
        Self {
            token,
            origin_turn,
            affinity_participant: None,
        }
    }

    pub fn participant(&self) -> Option<&str> {
        self.token
            .as_deref()
            .and_then(crate::inference::seat_usage::participant_for_token)
    }

    pub fn wire_participant(&self) -> Option<&str> {
        self.participant().or(self.affinity_participant.as_deref())
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn origin_turn(&self) -> Option<&str> {
        self.origin_turn.as_deref()
    }

    pub fn record_error(&self, error: &BackendError) {
        if let Some(token) = &self.token {
            crate::inference::seat_usage::record_route_error_with_turn(
                token,
                self.origin_turn.as_deref(),
                &error.to_string(),
                error.routes(),
            );
        }
    }

    pub fn record_usage(&self, usage: &crate::inference::responses_wire::ResponseUsage) {
        if let Some(token) = &self.token {
            chat::record_seat_usage_with_turn(token, self.origin_turn.as_deref(), usage);
        }
    }

    pub fn into_stream(self, stream: &InferenceStream) -> SeatStream {
        SeatStream {
            seat: self,
            routes: stream.metadata_handle().routes(),
        }
    }
}

/// A seat's open stream. A model call that breaks after its first byte is kept on the route
/// the stream opened on, after the routes that failed before it.
pub struct SeatStream {
    seat: SeatRequest,
    routes: Vec<RouteFailure>,
}

impl SeatStream {
    pub fn routes(&self) -> &[RouteFailure] {
        &self.routes
    }

    pub fn record_error(&self, message: &str) {
        if let Some(token) = self.seat.token() {
            crate::inference::seat_usage::record_route_error_with_turn(
                token,
                self.seat.origin_turn(),
                message,
                &self.routes,
            );
        }
    }

    pub fn record_usage(&self, usage: &crate::inference::responses_wire::ResponseUsage) {
        self.seat.record_usage(usage);
    }
}

async fn complete_for_adapter(
    backend: &dyn InferenceHttpBackend,
    request: crate::inference::InferenceRequest,
    seat_req: &SeatRequest,
) -> Result<crate::inference::ResponseObject, BackendError> {
    let stream = backend.stream(request).await?;
    let seat = seat_req.clone().into_stream(&stream);
    let routed = |error| {
        BackendError::from(crate::inference::RouteError {
            error,
            routes: seat.routes().to_vec(),
        })
    };
    let response = stream.collect().await.map_err(routed)?;
    if responses::failed_response(&response) {
        if let Some(usage) = &response.usage {
            seat.record_usage(usage);
        }
        return Err(routed(
            crate::inference::InferenceError::BackendUnavailable(
                responses::response_failure_message(&response),
            ),
        ));
    }
    Ok(response)
}

pub fn pending_model_response(
    canonical_id: &str,
    status: &'static str,
    progress: Option<serde_json::Value>,
) -> axum::response::Response {
    let mut body = json!({
        "status": status,
        "message": "Model download in progress. Retry after a short delay.",
        "model_id": canonical_id,
    });
    if let Some(progress_value) = progress {
        body["progress"] = progress_value;
    }
    (StatusCode::ACCEPTED, axum::Json(body)).into_response()
}

pub async fn require_ready_model(
    state: &InferenceHttpState,
    requested_model: &str,
    default_api_format: crate::inference::ApiFormat,
    seat_participant: Option<&str>,
) -> Result<ReadyModel, axum::response::Response> {
    match state
        .backend
        .resolve_model_for_seat(requested_model, default_api_format, seat_participant)
        .await
    {
        Ok(ModelResolution::Ready(ready)) => Ok(ready),
        Ok(ModelResolution::Pending {
            canonical_id,
            status,
        }) => {
            let progress = state
                .backend
                .model_status(&canonical_id)
                .await
                .ok()
                .and_then(|s| s.progress);
            Err(pending_model_response(&canonical_id, status, progress))
        }
        Err(error) => Err(map_backend_error(error)),
    }
}
