use crate::inference::cloud::openai_compatible::{self, resolve_api_key};
use crate::inference::responses_wire::ResponseUsage;
use crate::inference::{CredentialStore, InferenceError};
use reqwest::Client;
use serde_json::{Value, json};
use std::sync::Arc;

/// A compact call's result: the canonical next context window plus the usage
/// the endpoint billed to produce it (absent when the response carried none).
pub struct CompactedWindow {
    pub items: Vec<Value>,
    pub usage: Option<ResponseUsage>,
    pub model: Option<String>,
    pub request_id: Option<String>,
    pub billing_address: Option<String>,
}

/// Compact a conversation window through the OpenAI `/v1/responses/compact`
/// endpoint. Non-streaming; the returned item list is the canonical next
/// context window and must be stored/applied whole.
pub async fn compact(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<CompactedWindow, InferenceError> {
    let api_key = resolve_api_key(credentials, credential_provider)?;

    let body = build_compact_request(model, input, instructions);
    let api_url = openai_compatible::api_url(base_url, "responses/compact");
    let mut request_builder = http
        .post(&api_url)
        .header("content-type", "application/json");
    if let Some(api_key) = api_key {
        request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
    }
    let response = request_builder.json(&body).send().await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(openai_compatible::error_from_body(
            status,
            error_text,
            credential_provider.unwrap_or("openai-compatible"),
        ));
    }

    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse compact response: {}", e))
    })?;
    parse_compact_window(body)
}

/// The compact endpoint takes `model`, `input` and `instructions`, and no
/// output cap: a token bound on the request cannot reach it, so a caller's
/// bound travels to the model inside `instructions`, as a word target.
pub fn build_compact_request(model: &str, input: Vec<Value>, instructions: Option<&str>) -> Value {
    let mut body = json!({
        "model": model,
        "input": input,
    });
    if let Some(instructions) = instructions {
        body["instructions"] = json!(instructions);
    }
    body
}

/// The compacted window is whatever the endpoint returns under `output` (or a
/// bare array body). It is never the request's own `input`: a response that
/// echoes the input back is not a summary, and accepting it persisted the
/// echo as a compaction marker, which then became the next call's input. One
/// party thread grew from 30 KB to 6 MB that way.
pub fn parse_compact_window(body: Value) -> Result<CompactedWindow, InferenceError> {
    let model = body.get("model").and_then(Value::as_str).map(str::to_owned);
    let (items, usage) = match body {
        Value::Array(items) => (Some(items), None),
        Value::Object(mut object) => {
            let usage = object
                .remove("usage")
                .and_then(|value| serde_json::from_value::<ResponseUsage>(value).ok());
            match object.remove("output") {
                Some(Value::Array(items)) => (Some(items), usage),
                _ => (None, usage),
            }
        }
        _ => (None, None),
    };
    let items = items.ok_or_else(|| {
        InferenceError::StreamParse("Compact response carried no item list".to_string())
    })?;
    Ok(CompactedWindow {
        items,
        usage,
        model,
        request_id: None,
        billing_address: None,
    })
}
