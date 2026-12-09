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

pub use backend::{
    BackendError, InferenceHttpBackend, ListedModel, ModelResolution, ModelStatusPayload,
    ReadyModel,
};
pub use json::{json_detail_response, parse_json_body, sse_data_event, sse_json_event};

pub struct InferenceHttpState {
    pub backend: Arc<dyn InferenceHttpBackend>,
    pub extensions: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl InferenceHttpState {
    pub fn new(backend: Arc<dyn InferenceHttpBackend>) -> Self {
        Self {
            backend,
            extensions: None,
        }
    }

    pub fn with_extensions(mut self, extensions: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        self.extensions = Some(extensions);
        self
    }
}

pub fn router(state: Arc<InferenceHttpState>) -> Router {
    let extra_media = state.backend.extra_media_router(Arc::clone(&state));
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
        .merge(extra_media)
}

pub fn map_backend_error(error: BackendError) -> axum::response::Response {
    let status = error.status_code();
    json_detail_response(status, error.to_string())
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
