use crate::inference::InferenceError;
use crate::inference::cloud::{ProviderChunk, ProviderFinishReason, ProviderUsage};
use serde_json::Value;

/// Parse Gemini SSE event into provider chunks.
pub fn parse_sse_event(
    _event_type: &str,
    data: &str,
) -> Vec<Result<ProviderChunk, InferenceError>> {
    let mut events = Vec::new();

    if data.is_empty() {
        return events;
    }

    let json: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return vec![Err(InferenceError::StreamParse(e.to_string()))],
    };

    if let Some(error) = json.get("error") {
        let error_type = error
            .get("status")
            .and_then(crate::inference::error::specific_error_code)
            .or_else(|| {
                error
                    .get("code")
                    .and_then(crate::inference::error::specific_error_code)
            });
        let message = error["message"]
            .as_str()
            .unwrap_or("Unknown error")
            .to_string();
        if json["usageMetadata"]["billed_cost_usd"].is_number() {
            events.push(Ok(ProviderChunk::Usage(parse_usage_metadata(
                &json["usageMetadata"],
            ))));
        }
        events.push(Ok(ProviderChunk::Error {
            error_type,
            message,
        }));
        return events;
    }

    if let Some(block_reason) = json
        .pointer("/promptFeedback/blockReason")
        .and_then(Value::as_str)
        .filter(|reason| {
            !reason.is_empty()
                && *reason != "BLOCK_REASON_UNSPECIFIED"
                && *reason != "BLOCKED_REASON_UNSPECIFIED"
        })
    {
        let detail = json
            .pointer("/promptFeedback/blockReasonMessage")
            .and_then(Value::as_str)
            .filter(|msg| !msg.is_empty())
            .map(|msg| format!("Prompt blocked by Gemini ({block_reason}): {msg}"))
            .unwrap_or_else(|| format!("Prompt blocked by Gemini ({block_reason})"));
        events.push(Ok(ProviderChunk::Error {
            error_type: Some("content_filter".to_string()),
            message: detail,
        }));
        return events;
    }

    let Some(candidates) = json["candidates"].as_array() else {
        return events;
    };
    if candidates.is_empty() {
        return events;
    }

    let candidate = &candidates[0];
    let content = &candidate["content"];
    for (idx, part) in content["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(text) = part["text"].as_str()
            && !text.is_empty()
        {
            if part["thought"].as_bool() == Some(true) {
                events.push(Ok(ProviderChunk::ReasoningDelta(text.to_string())));
            } else {
                events.push(Ok(ProviderChunk::TextDelta(text.to_string())));
            }
        }
        if part.get("functionCall").is_none()
            && let Some(sig) = part
                .get("thoughtSignature")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            events.push(Ok(ProviderChunk::ReasoningMetadata(serde_json::json!({
                "thoughtSignature": sig,
                "google": { "thought_signature": sig }
            }))));
        }

        if let Some(fc) = part.get("functionCall") {
            let Some(name) = fc["name"].as_str().map(|s| s.to_string()) else {
                continue;
            };
            let args = fc
                .get("args")
                .cloned()
                .unwrap_or(Value::Object(Default::default()));
            let wire_id = fc
                .get("id")
                .and_then(Value::as_str)
                .filter(|raw| !raw.is_empty())
                .map(str::to_string);
            let mut meta = serde_json::Map::new();
            if let Some(thought_signature) = part
                .get("thoughtSignature")
                .or_else(|| fc.get("thoughtSignature"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                meta.insert(
                    "thoughtSignature".to_string(),
                    serde_json::json!(thought_signature),
                );
                meta.insert(
                    "google".to_string(),
                    serde_json::json!({ "thought_signature": thought_signature }),
                );
            }
            if let Some(ref eid) = wire_id {
                meta.insert("geminiExplicitId".to_string(), serde_json::json!(eid));
            }
            let metadata = (!meta.is_empty()).then_some(Value::Object(meta));
            static NEXT_FC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = NEXT_FC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let id = wire_id.unwrap_or_else(|| format!("fc_{}_{}_{}", name, idx, seq));
            events.push(Ok(ProviderChunk::ToolCallStart {
                id: id.clone(),
                name,
                metadata,
            }));
            events.push(Ok(ProviderChunk::ToolCallDelta {
                id: id.clone(),
                input_json: args.to_string(),
            }));
            events.push(Ok(ProviderChunk::ToolCallEnd { id }));
        }
    }

    if let Some(finish_reason) = candidate["finishReason"].as_str() {
        let reason = match finish_reason {
            "STOP" => ProviderFinishReason::Stop,
            "MAX_TOKENS" => ProviderFinishReason::Length,
            _ => ProviderFinishReason::Stop,
        };

        events.push(Ok(ProviderChunk::Done {
            usage: json
                .get("usageMetadata")
                .map(parse_usage_metadata)
                .unwrap_or_default(),
            finish_reason: reason,
        }));
    }

    events
}

pub fn parse_usage_metadata(usage: &Value) -> ProviderUsage {
    ProviderUsage {
        billed_cost_usd: usage["billed_cost_usd"].as_f64(),
        request_id: usage["request_id"].as_str().map(str::to_owned),
        input_tokens: usage["promptTokenCount"].as_u64().unwrap_or(0),
        output_tokens: usage["candidatesTokenCount"].as_u64().unwrap_or(0),
        total_tokens: usage["totalTokenCount"].as_u64(),
        cache_read_input_tokens: usage["cachedContentTokenCount"].as_u64().unwrap_or(0),
        cache_creation_input_tokens: 0,
        reasoning_tokens: usage["thoughtsTokenCount"].as_u64().unwrap_or(0),
        cost_usd: None,
    }
}
