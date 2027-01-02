//! HTTP tokenizer endpoints: /tokenize and /detokenize (vLLM compatible).
//!
//! Exposes `/tokenize` and `/detokenize` at the root and under `/v1`, backed by
//! the resolved model's `tokenizer.json` rendered through the model's formatter
//! profile for chat messages so the ids are the ones generation would see.

use std::sync::Arc;

use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::InferenceHttpState;
use crate::inference::ApiFormat;

/// Content parts that need media preprocessing before tokenization.
const MEDIA_PART_TYPES: [&str; 10] = [
    "image_url",
    "input_image",
    "image",
    "video_url",
    "input_video",
    "video",
    "input_audio",
    "audio",
    "file",
    "input_file",
];

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(crate) struct TokenizeBody {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    messages: Option<Vec<Value>>,
    #[serde(default)]
    tools: Option<Vec<Value>>,
    #[serde(default = "default_true")]
    add_special_tokens: bool,
    #[serde(default = "default_true")]
    add_generation_prompt: bool,
    #[serde(default)]
    continue_final_message: bool,
    #[serde(default)]
    return_token_strs: bool,
    #[serde(default)]
    chat_template_kwargs: Option<Map<String, Value>>,
    #[serde(default)]
    chat_template: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DetokenizeBody {
    #[serde(default)]
    model: Option<String>,
    tokens: Vec<i64>,
}

/// A validated tokenize request handed to the backend.
#[derive(Debug, Clone)]
pub struct TokenizeInput {
    pub prompt: Option<String>,
    pub messages: Option<Vec<Value>>,
    pub tools: Option<Vec<Value>>,
    pub add_special_tokens: bool,
    pub add_generation_prompt: bool,
    pub return_token_strs: bool,
}

/// Response for /tokenize.
#[derive(Debug, Clone, Serialize)]
pub struct TokenizeResponse {
    pub count: usize,
    pub max_model_len: Option<i64>,
    pub tokens: Vec<u32>,
    pub token_strs: Option<Vec<String>>,
}

fn require_model(model: Option<&str>) -> Result<&str, Response> {
    match model {
        Some(model) if !model.is_empty() => Ok(model),
        _ => Err(super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "`model` is required.",
        )),
    }
}

fn reject_media_parts(messages: &[Value]) -> Result<(), String> {
    for message in messages {
        let Some(content) = message.get("content") else {
            continue;
        };
        let Some(parts) = content.as_array() else {
            continue;
        };
        for part in parts {
            let Some(part_type) = part.get("type").and_then(Value::as_str) else {
                continue;
            };
            if MEDIA_PART_TYPES.contains(&part_type) {
                return Err(format!(
                    "Content part type '{part_type}' is not supported by /tokenize; only text content can be tokenized."
                ));
            }
        }
    }
    Ok(())
}

/// Collapse text-only content part lists into the plain string form.
fn text_only_messages(messages: &[Value]) -> Vec<Value> {
    messages
        .iter()
        .map(|message| {
            let mut entry = message.as_object().cloned().unwrap_or_default();
            if let Some(Value::Array(parts)) = entry.get("content") {
                let text: String = parts
                    .iter()
                    .filter_map(|part| {
                        let part = part.as_object()?;
                        if part.get("type").and_then(Value::as_str) != Some("text") {
                            return None;
                        }
                        Some(match part.get("text") {
                            Some(Value::String(text)) => text.clone(),
                            Some(Value::Null) | None => String::new(),
                            Some(other) => other.to_string(),
                        })
                    })
                    .collect();
                entry.insert("content".to_string(), Value::String(text));
            }
            Value::Object(entry)
        })
        .collect()
}

/// Tokenize a raw prompt or chat messages (vLLM compatible).
pub(crate) async fn handle_tokenize(
    State(state): State<Arc<InferenceHttpState>>,
    payload: Result<Json<TokenizeBody>, JsonRejection>,
) -> Response {
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };
    if request.prompt.is_none() == request.messages.is_none() {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Provide exactly one of `prompt` or `messages`.",
        );
    }
    if request.continue_final_message && request.add_generation_prompt {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Cannot set both `continue_final_message` and `add_generation_prompt` to True.",
        );
    }
    if let Some(messages) = &request.messages
        && messages.iter().any(|message| !message.is_object())
    {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "`messages` must be a list of message objects.",
        );
    }
    if request.chat_template.is_some() {
        return super::json_detail_response(
            StatusCode::BAD_REQUEST,
            "Per-request chat_template is not supported; the model's chat template is always used.",
        );
    }
    if request
        .chat_template_kwargs
        .as_ref()
        .is_some_and(|kwargs| !kwargs.is_empty())
    {
        return super::json_detail_response(
            StatusCode::BAD_REQUEST,
            "chat_template_kwargs is not supported; the model's formatter profile owns the chat template.",
        );
    }
    if let Some(messages) = &request.messages
        && let Err(detail) = reject_media_parts(messages)
    {
        return super::json_detail_response(StatusCode::BAD_REQUEST, detail);
    }

    let model_id = match require_model(request.model.as_deref()) {
        Ok(model_id) => model_id,
        Err(response) => return response,
    };
    let model = match super::require_ready_model(
        state.as_ref(),
        model_id,
        ApiFormat::ChatCompletions,
        None,
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let input = TokenizeInput {
        prompt: request.prompt,
        messages: request.messages.as_deref().map(text_only_messages),
        tools: request.tools,
        add_special_tokens: request.add_special_tokens,
        add_generation_prompt: request.add_generation_prompt && !request.continue_final_message,
        return_token_strs: request.return_token_strs,
    };
    match state.backend.tokenize(&model, input).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => super::map_backend_error(error),
    }
}

/// Decode token ids to text (vLLM compatible).
pub(crate) async fn handle_detokenize(
    State(state): State<Arc<InferenceHttpState>>,
    payload: Result<Json<DetokenizeBody>, JsonRejection>,
) -> Response {
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let model_id = match require_model(request.model.as_deref()) {
        Ok(model_id) => model_id,
        Err(response) => return response,
    };
    let model = match super::require_ready_model(
        state.as_ref(),
        model_id,
        ApiFormat::ChatCompletions,
        None,
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    match state.backend.detokenize(&model, request.tokens).await {
        Ok(prompt) => Json(json!({ "prompt": prompt })).into_response(),
        Err(error) => super::map_backend_error(error),
    }
}
