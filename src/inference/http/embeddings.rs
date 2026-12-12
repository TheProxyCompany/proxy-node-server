use std::sync::Arc;

use crate::inference::ApiFormat;
use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::InferenceHttpState;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EmbeddingInput {
    Text(String),
    TextBatch(Vec<String>),
    Tokens(Vec<i32>),
    TokenBatches(Vec<Vec<i32>>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmbeddingRequest {
    input: EmbeddingInput,
    model: String,
    #[allow(dead_code)]
    #[serde(default = "default_encoding_format")]
    encoding_format: String,
}

fn default_encoding_format() -> String {
    "float".to_string()
}

pub(crate) async fn handle_embeddings_request(
    State(state): State<Arc<InferenceHttpState>>,
    payload: Result<Json<EmbeddingRequest>, JsonRejection>,
) -> Response {
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };

    let model = match super::require_ready_model(
        state.as_ref(),
        request.model.as_str(),
        ApiFormat::Responses,
        None,
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let input_text = match request.input {
        EmbeddingInput::Text(text) => text,
        EmbeddingInput::TextBatch(entries) if !entries.is_empty() => entries[0].clone(),
        EmbeddingInput::TextBatch(_) => {
            return super::json_detail_response(
                StatusCode::BAD_REQUEST,
                "Only string input is currently supported for embeddings",
            );
        }
        EmbeddingInput::Tokens(tokens) => {
            let _ = tokens.len();
            return super::json_detail_response(
                StatusCode::BAD_REQUEST,
                "Only string input is currently supported for embeddings",
            );
        }
        EmbeddingInput::TokenBatches(batches) => {
            let _ = batches.len();
            return super::json_detail_response(
                StatusCode::BAD_REQUEST,
                "Only string input is currently supported for embeddings",
            );
        }
    };

    match state.backend.embed_batch(&model, vec![input_text]).await {
        Ok(mut embeddings) => {
            let embedding = embeddings.pop().unwrap_or_default();
            Json(json!({
                "object": "list",
                "data": [{
                    "object": "embedding",
                    "embedding": embedding,
                    "index": 0,
                }],
                "model": request.model,
                "usage": {
                    "prompt_tokens": 0,
                    "total_tokens": 0,
                }
            }))
            .into_response()
        }
        Err(error) => super::map_backend_error(error),
    }
}
