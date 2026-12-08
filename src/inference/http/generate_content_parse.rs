//! Request parsing for native Google Gemini `/v1beta/models` ingress.

use axum::http::{HeaderMap, header};
use serde_json::{Map, Value, json};

use super::ReadyModel;
use crate::inference::{ContentBlock, ImageSource, InferenceRequest, Message, Role};

#[path = "generate_content_parse_helpers.rs"]
mod helpers;
use helpers::{
    PendingToolCall, PendingToolResponse, apply_generation_config, ensure_no_unmatched_calls,
    pair_turn_responses, parse_function_calling_config, parse_gemini_tools,
    parse_system_instruction, requires_tool_call_pairing,
};

pub(crate) fn normalize_model_path_segment(raw_model: &str) -> &str {
    let trimmed = raw_model.trim().trim_matches('/');
    if trimmed.starts_with(crate::inference::proxy_credits::MODEL_PREFIX) {
        trimmed
    } else {
        trimmed.strip_prefix("models/").unwrap_or(trimmed).trim()
    }
}

pub(crate) fn parse_gemini_query(
    query: Option<&str>,
    headers: &HeaderMap,
) -> (bool, Option<String>) {
    let mut alt_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/event-stream"));
    let mut query_key = None;
    if let Some(raw_query) = query {
        for pair in raw_query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.eq_ignore_ascii_case("alt") && v.eq_ignore_ascii_case("sse") {
                alt_sse = true;
            } else if k == "key" && query_key.is_none() {
                let plus = v.replace('+', " ");
                let decoded = urlencoding::decode(&plus)
                    .map(|c| c.into_owned())
                    .unwrap_or(plus);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    query_key = Some(trimmed.to_string());
                }
            }
        }
    }
    (alt_sse, query_key)
}

pub(crate) fn extract_seat_token(headers: &HeaderMap, query_key: Option<&str>) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()))
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .or(query_key)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

pub(crate) fn build_inference_request(
    model: &ReadyModel,
    body: &Value,
) -> Result<InferenceRequest, String> {
    let contents = body
        .get("contents")
        .and_then(Value::as_array)
        .ok_or("contents must be a non-empty array")?;
    if contents.is_empty() {
        return Err("contents must include at least one entry".to_string());
    }

    let requires_call_pairing = requires_tool_call_pairing(&model.model);
    let mut messages = Vec::with_capacity(contents.len());
    let mut pending_calls: Vec<PendingToolCall> = Vec::new();
    let mut next_call_seq = 0usize;

    for entry in contents {
        let role = match entry.get("role").and_then(Value::as_str) {
            None | Some("user") => Role::User,
            Some("model" | "assistant") => Role::Assistant,
            Some("system") => Role::System,
            Some(other) => return Err(format!("Unsupported content role '{other}'")),
        };
        let parts = entry
            .get("parts")
            .and_then(Value::as_array)
            .ok_or("Each contents entry requires a parts array")?;

        let has_function_call = parts
            .iter()
            .any(|p| p.get("functionCall").is_some() || p.get("function_call").is_some());
        let has_function_response = parts
            .iter()
            .any(|p| p.get("functionResponse").is_some() || p.get("function_response").is_some());

        if role == Role::Assistant {
            if !has_function_call || !pending_calls.is_empty() {
                ensure_no_unmatched_calls(&pending_calls, requires_call_pairing)?;
                pending_calls.clear();
            }
        } else if !has_function_response && !pending_calls.is_empty() {
            ensure_no_unmatched_calls(&pending_calls, requires_call_pairing)?;
            pending_calls.clear();
        }

        let mut msg = Message {
            role,
            name: None,
            reasoning_content: None,
            content: Vec::with_capacity(parts.len()),
        };

        let mut turn_responses: Vec<(usize, PendingToolResponse)> = Vec::new();

        for part in parts {
            if let Some(fc) = part
                .get("functionCall")
                .or_else(|| part.get("function_call"))
            {
                if role != Role::Assistant {
                    return Err("functionCall parts are only valid in model turns".to_string());
                }
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("functionCall.name is required")?
                    .to_string();
                let wire_id = fc
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let idx = next_call_seq;
                next_call_seq += 1;
                let id = format!("gemini_call_{idx}");
                pending_calls.push(PendingToolCall {
                    internal_id: id.clone(),
                    name: name.clone(),
                    wire_id: wire_id.clone(),
                    matched: false,
                });
                let input = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                let sig = part
                    .get("thoughtSignature")
                    .or_else(|| part.get("thought_signature"))
                    .or_else(|| fc.get("thoughtSignature"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let mut meta = Map::new();
                if let Some(s) = sig {
                    meta.insert("thoughtSignature".to_string(), json!(s));
                    meta.insert("google".to_string(), json!({ "thought_signature": s }));
                }
                if let Some(wid) = wire_id {
                    meta.insert("geminiExplicitId".to_string(), json!(wid));
                }
                let provider_metadata = (!meta.is_empty()).then_some(Value::Object(meta));
                msg.content.push(ContentBlock::ToolUse {
                    id,
                    name,
                    input,
                    provider_metadata,
                });
                continue;
            }

            if let Some(fr) = part
                .get("functionResponse")
                .or_else(|| part.get("function_response"))
            {
                let name = fr
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("functionResponse.name is required")?
                    .to_string();
                let wire_id = fr
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let response_val = fr.get("response").cloned().unwrap_or_else(|| json!({}));
                let content_str = match response_val {
                    Value::String(s) => json!({ "result": s }).to_string(),
                    other => serde_json::to_string(&other)
                        .map_err(|e| format!("Invalid functionResponse.response: {e}"))?,
                };
                let mut response_meta = Map::new();
                response_meta.insert("name".to_string(), json!(name.as_str()));
                if let Some(ref wid) = wire_id {
                    response_meta.insert("id".to_string(), json!(wid));
                }
                let slot = msg.content.len();
                msg.content.push(ContentBlock::ToolResult {
                    tool_use_id: String::new(),
                    content: content_str,
                    is_error: false,
                    cache_control: None,
                    provider_metadata: Some(json!({ "geminiFunctionResponse": response_meta })),
                });
                turn_responses.push((slot, PendingToolResponse { name, wire_id }));
                continue;
            }

            if let Some(blob) = part.get("inlineData").or_else(|| part.get("inline_data")) {
                let mime_type = blob
                    .get("mimeType")
                    .or_else(|| blob.get("mime_type"))
                    .and_then(Value::as_str)
                    .ok_or("inlineData.mimeType is required")?;
                let data = blob
                    .get("data")
                    .and_then(Value::as_str)
                    .ok_or("inlineData.data is required")?;
                msg.content.push(ContentBlock::Image {
                    source: ImageSource::normalized_base64(mime_type, data),
                });
                continue;
            }

            if let Some(fd) = part.get("fileData").or_else(|| part.get("file_data")) {
                let file_uri = fd
                    .get("fileUri")
                    .or_else(|| fd.get("file_uri"))
                    .and_then(Value::as_str)
                    .ok_or("fileData.fileUri is required")?;
                let declared_mime = fd
                    .get("mimeType")
                    .or_else(|| fd.get("mime_type"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty());
                msg.content.push(ContentBlock::Image {
                    source: ImageSource::from_url_with_media_type(file_uri, declared_mime),
                });
                continue;
            }

            let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
            let sig = part
                .get("thoughtSignature")
                .or_else(|| part.get("thought_signature"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            if is_thought {
                let text = part.get("text").and_then(Value::as_str).unwrap_or("");
                if !text.is_empty() {
                    match msg.reasoning_content.as_mut() {
                        Some(existing) => existing.push_str(text),
                        None => msg.reasoning_content = Some(text.to_string()),
                    }
                }
                let mut block_obj = json!({
                    "thought": true,
                    "text": text,
                });
                if let Some(s) = sig {
                    block_obj["thoughtSignature"] = json!(s);
                }
                msg.content.push(ContentBlock::ProviderReasoning {
                    provider: "google".to_string(),
                    block: block_obj,
                });
                continue;
            }

            if let Some(text) = part.get("text").and_then(Value::as_str) {
                if role == Role::Assistant
                    && let Some(s) = sig
                {
                    msg.content.push(ContentBlock::ProviderReasoning {
                        provider: "google".to_string(),
                        block: json!({
                            "thought": true,
                            "text": "",
                            "thoughtSignature": s,
                        }),
                    });
                }
                msg.content.push(ContentBlock::Text {
                    text: text.to_string(),
                    cache_control: None,
                });
                continue;
            }

            if role == Role::Assistant
                && let Some(s) = sig
            {
                msg.content.push(ContentBlock::ProviderReasoning {
                    provider: "google".to_string(),
                    block: json!({
                        "thought": true,
                        "text": "",
                        "thoughtSignature": s,
                    }),
                });
                continue;
            }

            return Err("Unsupported Gemini content part".to_string());
        }

        if !turn_responses.is_empty() {
            pair_turn_responses(
                &mut msg.content,
                &turn_responses,
                &mut pending_calls,
                &mut next_call_seq,
                requires_call_pairing,
            )?;
        }

        messages.push(msg);
    }

    ensure_no_unmatched_calls(&pending_calls, requires_call_pairing)?;

    let mut request = InferenceRequest::new(model.model.clone(), messages);
    if let Some(sys) = body
        .get("systemInstruction")
        .or_else(|| body.get("system_instruction"))
        .filter(|v| !v.is_null())
    {
        let sys_text = parse_system_instruction(sys)?;
        if !sys_text.is_empty() {
            request.system = Some(sys_text);
        }
    }

    let mut config = request
        .model
        .request_config
        .take()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    if let Some(tools_val) = body.get("tools").filter(|v| !v.is_null()) {
        parse_gemini_tools(tools_val, &mut request, &mut config)?;
    }

    if let Some(fc_cfg) = body
        .get("toolConfig")
        .or_else(|| body.get("tool_config"))
        .and_then(|tc| {
            tc.get("functionCallingConfig")
                .or_else(|| tc.get("function_calling_config"))
        })
    {
        parse_function_calling_config(fc_cfg, &mut request, &mut config)?;
    }

    if let Some(gen_cfg) = body
        .get("generationConfig")
        .or_else(|| body.get("generation_config"))
        .and_then(Value::as_object)
    {
        apply_generation_config(&mut request, &mut config, gen_cfg)?;
    }

    if let Some(safety) = body
        .get("safetySettings")
        .or_else(|| body.get("safety_settings"))
        .filter(|v| !v.is_null())
    {
        config.insert("gemini_safety_settings".to_string(), safety.clone());
    }
    if let Some(cached) = body
        .get("cachedContent")
        .or_else(|| body.get("cached_content"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        config.insert("gemini_cached_content".to_string(), json!(cached));
    }

    if !config.is_empty() {
        request.model.request_config = Some(Value::Object(config));
    }
    Ok(request)
}
