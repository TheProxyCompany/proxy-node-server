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

/// A seat's open stream. A model call that breaks after its first byte is kept on the route
/// the stream opened on, after the routes that failed before it.
pub struct SeatStream {
    token: Option<String>,
    routes: Vec<RouteFailure>,
}

impl SeatStream {
    pub fn new(seat_token: Option<&str>, stream: &InferenceStream) -> Self {
        Self {
            token: seat_token.map(str::to_string),
            routes: stream.metadata_handle().routes(),
        }
    }

    pub fn routes(&self) -> &[RouteFailure] {
        &self.routes
    }

    pub fn record_error(&self, message: &str) {
        if let Some(token) = &self.token {
            crate::inference::seat_usage::record_route_error(token, message, &self.routes);
        }
    }
}

/// Keep a failed model call for a seat whose harness does not pass the response body on.
pub fn record_seat_error(seat_token: Option<&str>, error: &BackendError) {
    if let Some(token) = seat_token {
        crate::inference::seat_usage::record_route_error(token, &error.to_string(), error.routes());
    }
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
