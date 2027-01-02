use std::sync::Arc;

use crate::inference::{ApiFormat, InferenceRequest, Message, ResponseObject, ResponseOutputItem};
use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures::future::join_all;
use serde::{Deserialize, Serialize};

use super::InferenceHttpState;

#[path = "completions_stream.rs"]
mod stream;
use stream::stream_completions;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PromptField {
    Single(String),
    Batch(Vec<String>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct CompletionRequest {
    model: String,
    #[serde(default = "default_prompt")]
    prompt: PromptField,
    #[serde(default = "default_max_completion_tokens")]
    max_completion_tokens: i32,
    #[serde(default = "default_temperature")]
    temperature: f64,
    #[serde(default = "default_top_p")]
    top_p: f64,
    #[serde(default)]
    min_p: f64,
    #[serde(default = "default_candidate_count")]
    n: i32,
    #[serde(default)]
    stream: bool,
    #[serde(default)]
    logprobs: Option<i32>,
    #[serde(default)]
    best_of: Option<i32>,
    #[serde(default)]
    top_k: i32,
    #[serde(default)]
    apply_chat_template: bool,
    #[serde(default)]
    return_progress: Option<bool>,
}

#[derive(Debug, Serialize)]
struct CompletionChoice {
    index: usize,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    logprobs: Option<Vec<f64>>,
    finish_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct CompletionUsage {
    input_tokens: u32,
    output_tokens: u32,
    total_tokens: u32,
}

#[derive(Debug, Serialize)]
struct CompletionResponse {
    id: String,
    object: &'static str,
    created: i64,
    model: String,
    choices: Vec<CompletionChoice>,
    usage: CompletionUsage,
    #[serde(skip_serializing_if = "Option::is_none")]
    system_fingerprint: Option<String>,
}

fn default_prompt() -> PromptField {
    PromptField::Single(String::new())
}

fn default_max_completion_tokens() -> i32 {
    256
}

fn default_temperature() -> f64 {
    1.0
}

fn default_top_p() -> f64 {
    1.0
}

fn default_candidate_count() -> i32 {
    1
}

pub(crate) async fn handle_completion_request(
    State(state): State<Arc<InferenceHttpState>>,
    payload: Result<Json<CompletionRequest>, JsonRejection>,
) -> Response {
    let request = match super::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };

    if request.n < 1 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "n must be at least 1.",
        );
    }
    if request.max_completion_tokens < 1 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "max_completion_tokens must be at least 1.",
        );
    }
    if request.temperature < 0.0 || request.temperature > 2.0 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "temperature is out of range.",
        );
    }
    if request.top_p < 0.0 || request.top_p > 1.0 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "top_p is out of range.",
        );
    }
    if request.min_p < 0.0 || request.min_p > 1.0 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "min_p is out of range.",
        );
    }
    if let Some(logprobs) = request.logprobs
        && !(0..=5).contains(&logprobs)
    {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "logprobs is out of range.",
        );
    }
    if request.top_k < 0 {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "top_k must be non-negative.",
        );
    }
    if request.stream && request.best_of.is_some_and(|best_of| best_of != request.n) {
        return super::json_detail_response(
            StatusCode::BAD_REQUEST,
            "Streaming cannot rank candidates before they finish.",
        );
    }
    if let Some(best_of) = request.best_of
        && best_of < request.n
    {
        return super::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "`best_of` ({best_of}) must be greater than or equal to `n` ({}).",
                request.n
            ),
        );
    }

    let model = match super::require_ready_model(
        state.as_ref(),
        request.model.as_str(),
        ApiFormat::ChatCompletions,
        None,
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let prompts = match request.prompt {
        PromptField::Single(prompt) => vec![prompt],
        PromptField::Batch(prompts) if prompts.is_empty() => {
            return super::json_detail_response(
                StatusCode::BAD_REQUEST,
                "Invalid prompt format. Expecting string or non-empty list of strings.",
            );
        }
        PromptField::Batch(prompts) => prompts,
    };

    let best_of = request.best_of.unwrap_or(request.n).max(1);
    let final_candidates = request.n.max(1);
    let inference_requests = prompts
        .into_iter()
        .map(|prompt| {
            let _ = request.apply_chat_template;
            let mut inference_request =
                InferenceRequest::new(model.model.clone(), vec![Message::user(prompt)]);
            inference_request.max_tokens = Some(request.max_completion_tokens as u32);
            inference_request.temperature = Some(request.temperature as f32);
            inference_request.top_p = Some(request.top_p as f32);
            if request.top_k > 0 {
                inference_request.top_k = Some(request.top_k);
            }
            if request.min_p > 0.0 {
                inference_request.min_p = Some(request.min_p);
            }
            if let Some(logprobs) = request.logprobs
                && logprobs > 0
            {
                inference_request.top_logprobs = Some(logprobs);
            }
            inference_request.n = Some(final_candidates);
            inference_request.best_of = Some(best_of);
            inference_request.final_candidates = Some(final_candidates.min(best_of));
            inference_request.return_progress = request.return_progress;
            inference_request
        })
        .collect::<Vec<_>>();

    if request.stream {
        return stream_completions(
            state,
            request.model.clone(),
            inference_requests,
            request.return_progress == Some(true),
            final_candidates.max(1) as usize,
        )
        .await;
    }

    let results = join_all(
        inference_requests
            .into_iter()
            .map(|inference_request| state.backend.complete(inference_request)),
    )
    .await;

    let mut input_tokens = 0_u32;
    let mut output_tokens = 0_u32;
    let mut choices = Vec::new();
    for (index, result) in results.into_iter().enumerate() {
        let response = match result {
            Ok(response) => response,
            Err(error) => return super::map_backend_error(error),
        };
        input_tokens += response
            .usage
            .as_ref()
            .map(|usage| usage.input_tokens)
            .unwrap_or(0);
        output_tokens += response
            .usage
            .as_ref()
            .map(|usage| usage.output_tokens)
            .unwrap_or(0);
        choices.push(convert_response_to_choice(&response, index));
    }

    Json(CompletionResponse {
        id: format!("cmpl-{}", uuid::Uuid::new_v4().simple()),
        object: "text_completion",
        created: chrono::Utc::now().timestamp(),
        model: request.model,
        choices,
        usage: CompletionUsage {
            input_tokens,
            output_tokens,
            total_tokens: input_tokens + output_tokens,
        },
        system_fingerprint: None,
    })
    .into_response()
}

fn convert_response_to_choice(response: &ResponseObject, index: usize) -> CompletionChoice {
    CompletionChoice {
        index,
        text: response
            .output
            .iter()
            .filter_map(|item| match item {
                ResponseOutputItem::Message(message) => Some(
                    message
                        .content
                        .iter()
                        .filter_map(|part| part.as_text().or_else(|| part.as_refusal()))
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect::<String>(),
        logprobs: None,
        finish_reason: Some(match response.status {
            crate::inference::OutputStatus::Completed => "stop".to_string(),
            crate::inference::OutputStatus::Incomplete => response
                .incomplete_details
                .as_ref()
                .map(|details| details.reason.clone())
                .unwrap_or_else(|| "length".to_string()),
            crate::inference::OutputStatus::Failed => "error".to_string(),
            crate::inference::OutputStatus::InProgress => "stop".to_string(),
        }),
    }
}
