#![allow(unused_imports)]
mod snapshot;
pub(crate) use snapshot::*;
pub mod stream;

pub(crate) mod request;

use std::collections::HashSet;
use std::sync::Arc;

use crate::inference::{
    ApiFormat, InferenceRequest, ResponseEvent, ResponseObject, ResponseOutputItem,
};
use async_stream::stream;
use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures::future::join_all;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::inference::anthropic_reasoning;
use crate::inference::cloud::chat_completions::google_tool_extra_content;
use crate::inference::http::{
    InferenceHttpState,
    json::{CancelOnDisconnect, open_stream_within_header_grace, stream_error_kind},
};
pub(crate) use request::ChatCompletionRequest;
use request::{build_instance_inference_request, normalize_chat_request};

pub(crate) const CHAT_COMPLETION_OBJECT: &str = "chat.completion";
pub(crate) const CHAT_COMPLETION_CHUNK_OBJECT: &str = "chat.completion.chunk";

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct ChatMessageDelta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reasoning_details: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) extra_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool_calls: Option<Vec<ChatToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) generation: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatToolCall {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub(crate) call_type: Option<String>,
    pub(crate) function: ChatToolCallFunction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) extra_content: Option<Value>,
}

impl ChatToolCall {
    pub(crate) fn from_call(
        index: Option<usize>,
        id: String,
        name: String,
        arguments: String,
        model: &str,
        metadata: Option<&Value>,
    ) -> Self {
        Self {
            index,
            id: Some(id),
            call_type: Some("function".to_string()),
            function: ChatToolCallFunction {
                name: Some(name),
                arguments: Some(arguments),
            },
            extra_content: google_tool_extra_content(model, metadata),
        }
    }

    pub(crate) fn from_output_item(
        index: Option<usize>,
        item: &ResponseOutputItem,
        model: &str,
    ) -> Option<Self> {
        match item {
            ResponseOutputItem::CustomToolCall(call) => Some(Self::from_call(
                index,
                call.call_id.clone(),
                call.name.clone(),
                serde_json::json!({"input": call.input}).to_string(),
                model,
                None,
            )),
            ResponseOutputItem::FunctionCall(call) => Some(Self::from_call(
                index,
                call.call_id.clone(),
                call.name.clone(),
                call.arguments.clone(),
                model,
                call.metadata.as_ref(),
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatToolCallFunction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) arguments: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionLogProb {
    pub(crate) token: String,
    pub(crate) logprob: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bytes: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) top_logprobs: Option<Vec<ChatCompletionLogProb>>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionLogProbsContent {
    pub(crate) content: Vec<ChatCompletionLogProb>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionChoice {
    pub(crate) index: usize,
    pub(crate) message: ChatMessageDelta,
    pub(crate) finish_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) logprobs: Option<ChatCompletionLogProbsContent>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionChunkChoice {
    pub(crate) index: usize,
    pub(crate) delta: ChatMessageDelta,
    pub(crate) finish_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) logprobs: Option<ChatCompletionLogProbsContent>,
}

#[derive(Debug, Clone)]
pub(crate) struct ChatCompletionUsage {
    settled_requests: std::collections::BTreeMap<String, f64>,
    pub(crate) cost_usd: Option<f64>,
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) cached_tokens: Option<u64>,
    pub(crate) reasoning_tokens: Option<u64>,
}

impl ChatCompletionUsage {
    pub(crate) fn from_response(usage: &crate::inference::responses_wire::ResponseUsage) -> Self {
        Self {
            cost_usd: usage.cost_usd,
            settled_requests: usage
                .request_id
                .clone()
                .zip(usage.billed_cost_usd)
                .into_iter()
                .collect(),
            input_tokens: u64::from(usage.input_tokens),
            output_tokens: u64::from(usage.output_tokens),
            cached_tokens: usage
                .input_tokens_details
                .as_ref()
                .map(|details| u64::from(details.cached_tokens)),
            reasoning_tokens: usage
                .output_tokens_details
                .as_ref()
                .map(|details| u64::from(details.reasoning_tokens)),
        }
    }

    pub(crate) fn add(&mut self, usage: &crate::inference::responses_wire::ResponseUsage) {
        let next = Self::from_response(usage);
        if next
            .settled_requests
            .keys()
            .any(|id| self.settled_requests.contains_key(id))
        {
            return;
        }
        self.settled_requests.extend(next.settled_requests);
        self.cost_usd = match (self.cost_usd, next.cost_usd) {
            (Some(left), Some(right)) => Some(left + right),
            (left, right) => left.or(right),
        };
        self.input_tokens += next.input_tokens;
        self.output_tokens += next.output_tokens;
        self.cached_tokens = self
            .cached_tokens
            .zip(next.cached_tokens)
            .map(|(left, right)| left + right);
        self.reasoning_tokens = self
            .reasoning_tokens
            .zip(next.reasoning_tokens)
            .map(|(left, right)| left + right);
    }
}

impl Serialize for ChatCompletionUsage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut value = json!({
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "prompt_tokens": self.input_tokens,
            "completion_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
        });
        if let Some(cost) = self.cost_usd {
            value["cost"] = json!(cost);
        }
        if self.settled_requests.len() == 1 {
            if let Some((id, cost)) = self.settled_requests.first_key_value() {
                value["request_id"] = json!(id);
                value["billed_cost_usd"] = json!(cost);
            }
        } else if !self.settled_requests.is_empty() {
            value["settled_requests"] = json!(self.settled_requests);
        }
        if let Some(cached) = self.cached_tokens {
            value["prompt_tokens_details"] = json!({"cached_tokens":cached});
        }
        if let Some(reasoning) = self.reasoning_tokens {
            value["completion_tokens_details"] = json!({"reasoning_tokens":reasoning});
        }
        value.serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionResponse {
    pub(crate) id: String,
    pub(crate) object: &'static str,
    pub(crate) created: i64,
    pub(crate) model: String,
    pub(crate) choices: Vec<ChatCompletionChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) usage: Option<ChatCompletionUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) system_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatCompletionChunk {
    pub(crate) id: String,
    pub(crate) object: &'static str,
    pub(crate) created: i64,
    pub(crate) model: String,
    pub(crate) choices: Vec<ChatCompletionChunkChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) usage: Option<ChatCompletionUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) system_fingerprint: Option<String>,
}

impl ChatCompletionChunk {
    pub(crate) fn with_choice(
        id: &str,
        created: i64,
        model: &str,
        index: usize,
        delta: ChatMessageDelta,
        finish_reason: Option<String>,
    ) -> Self {
        Self {
            id: id.to_string(),
            object: CHAT_COMPLETION_CHUNK_OBJECT,
            created,
            model: model.to_string(),
            choices: vec![ChatCompletionChunkChoice {
                index,
                delta,
                finish_reason,
                logprobs: None,
            }],
            usage: None,
            system_fingerprint: None,
        }
    }

    pub(crate) fn into_sse(self) -> Result<axum::response::sse::Event, serde_json::Error> {
        crate::inference::http::sse_json_event("message", &self)
    }
}

pub(crate) async fn handle_completion_request(
    State(state): State<Arc<InferenceHttpState>>,
    headers: axum::http::HeaderMap,
    payload: Result<Json<ChatCompletionRequest>, JsonRejection>,
) -> Response {
    let seat_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_string);
    let payload = match payload {
        Err(JsonRejection::JsonDataError(error))
            if std::error::Error::source(&error).is_some_and(|source| {
                source
                    .to_string()
                    .starts_with("duplicate field `max_completion_tokens`")
            }) =>
        {
            return crate::inference::http::json_detail_response(
                StatusCode::BAD_REQUEST,
                error.body_text(),
            );
        }
        other => other,
    };
    let request = match crate::inference::http::parse_json_body(payload) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let _ = (&request.parallel_tool_calls, &request.stream_options);

    let normalized_instances = match normalize_chat_request(&request) {
        Ok(instances) => instances,
        Err(message) => {
            return crate::inference::http::json_detail_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                message,
            );
        }
    };
    if normalized_instances.is_empty() {
        return crate::inference::http::json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "At least one prompt is required.",
        );
    }

    let model = match crate::inference::http::require_ready_model(
        state.as_ref(),
        request.model.as_str(),
        ApiFormat::ChatCompletions,
        seat_token
            .as_deref()
            .and_then(crate::inference::seat_usage::participant_for_token),
    )
    .await
    {
        Ok(model) => model,
        Err(response) => return response,
    };

    let mut inference_requests = match normalized_instances
        .iter()
        .map(|instance| build_instance_inference_request(&model, instance, &request))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(requests) => requests,
        Err(message) => {
            return crate::inference::http::json_detail_response(StatusCode::BAD_REQUEST, message);
        }
    };

    let affinity_participant = headers
        .get("x-session-affinity")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|agent_id| !agent_id.is_empty())
        .map(|agent_id| format!("proxy.direct.{agent_id}:{agent_id}"));
    let seat_participant = seat_token
        .as_deref()
        .and_then(crate::inference::seat_usage::participant_for_token)
        .or(affinity_participant.as_deref())
        .map(str::to_owned);
    for req in &mut inference_requests {
        req.seat_participant = seat_participant.clone();
    }
    if let Some(first) = inference_requests.first() {
        state
            .backend
            .record_seat_wire_composition(seat_participant.as_deref(), first);
    }

    if request.stream.unwrap_or(false) {
        return stream_chat_responses(state, request.model, inference_requests, seat_token).await;
    }

    let results = join_all(
        inference_requests
            .into_iter()
            .map(|inference_request| state.backend.complete(inference_request)),
    )
    .await;

    let mut usage: Option<ChatCompletionUsage> = None;
    let mut complete_usage = true;
    let mut choices = Vec::new();
    for (index, result) in results.into_iter().enumerate() {
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                if let Some(token) = seat_token.as_deref() {
                    crate::inference::seat_usage::record_error(token, &error.to_string());
                }
                return crate::inference::http::map_backend_error(error);
            }
        };
        match response.usage.as_ref() {
            Some(next) => match &mut usage {
                Some(usage) => usage.add(next),
                None => usage = Some(ChatCompletionUsage::from_response(next)),
            },
            None => complete_usage = false,
        }
        if let (Some(token), Some(usage)) = (seat_token.as_deref(), response.usage.as_ref()) {
            record_seat_usage(token, usage);
        }
        choices.push(response_to_chat_choice(&response, index));
    }

    Json(ChatCompletionResponse {
        id: generate_chat_completion_id(),
        object: CHAT_COMPLETION_OBJECT,
        created: now_timestamp(),
        model: request.model,
        choices,
        usage: complete_usage.then_some(usage).flatten(),
        system_fingerprint: None,
    })
    .into_response()
}

pub(crate) fn record_seat_usage(
    seat_token: &str,
    usage: &crate::inference::responses_wire::ResponseUsage,
) {
    crate::inference::seat_usage::record(seat_token, usage);
}

pub(crate) use stream::*;
