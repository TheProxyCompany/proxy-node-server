use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};

use super::InferenceHttpState;

#[derive(Serialize)]
struct ModelStatusResponse<'a> {
    model_id: &'a str,
    state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    progress: Option<&'a Value>,
}

#[derive(Serialize)]
struct ModelListEntry<'a> {
    id: &'a str,
    object: &'static str,
    created: i64,
    owned_by: &'static str,
    state: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    hf_repo: &'a str,
    canonical_id: &'a str,
    model_path: &'a str,
    #[serde(flatten)]
    metadata: &'a std::collections::HashMap<String, String>,
}

pub(crate) async fn list_models(State(state): State<Arc<InferenceHttpState>>) -> Response {
    match state.backend.list_models().await {
        Ok(models) => Json(json!({
            "object": "list",
            "data": models.iter().map(|model| {
                ModelListEntry {
                    id: model.id.as_str(),
                    object: "model",
                    created: 0,
                    owned_by: "orchard",
                    state: model.state.as_str(),
                    source: model.source.as_str(),
                    hf_repo: model.hf_repo.as_str(),
                    canonical_id: model.canonical_id.as_str(),
                    model_path: model.model_path.as_str(),
                    metadata: &model.metadata,
                }
            }).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(error) => super::map_backend_error(error),
    }
}

pub(crate) async fn get_model_status(
    Path(model_id): Path<String>,
    State(state): State<Arc<InferenceHttpState>>,
) -> Response {
    match state.backend.model_status(model_id.as_str()).await {
        Ok(status) => Json(ModelStatusResponse {
            model_id: status.model_id.as_str(),
            state: status.state.as_str(),
            error: status.error.as_deref(),
            progress: status.progress.as_ref(),
        })
        .into_response(),
        Err(error) => super::map_backend_error(error),
    }
}
