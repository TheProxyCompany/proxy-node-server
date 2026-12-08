#![allow(unused_imports)]
use super::*;

/// Build Gemini API request body.
#[cfg(test)]
pub fn build_request(request: &InferenceRequest, strip_thought_signatures: bool) -> GeminiRequest {
    build_request_for_endpoint(request, None, strip_thought_signatures)
}

pub fn build_request_for_endpoint(
    request: &InferenceRequest,
    endpoint_key: Option<&str>,
    strip_thought_signatures: bool,
) -> GeminiRequest {
    let mut contents: Vec<GeminiContent> = Vec::new();
    let (leading_system_texts, raw_conversation_messages) = if request.system.is_none() {
        adaptive::split_leading_static_system(&request.messages)
    } else {
        (Vec::new(), &request.messages[..])
    };
    let filtered_conversation_messages =
        adaptive::filter_habit_observation_bloat(raw_conversation_messages);

    let config_obj = request
        .model
        .request_config
        .as_ref()
        .and_then(Value::as_object);

    let mut pending_model_parts: Option<(Vec<GeminiPart>, Vec<PendingModelCall>)> = None;
    let mut pending_fn_responses: Vec<PendingFnResponse> = Vec::new();
    let mut pending_user_parts: Vec<GeminiPart> = Vec::new();

    let flush_pending_window =
        |contents: &mut Vec<GeminiContent>,
         pending_model_parts: &mut Option<(Vec<GeminiPart>, Vec<PendingModelCall>)>,
         pending_fn_responses: &mut Vec<PendingFnResponse>,
         pending_user_parts: &mut Vec<GeminiPart>| {
            let mut matched_responses: Vec<GeminiPart> = Vec::new();
            if let Some((mut model_parts, model_calls)) = pending_model_parts.take() {
                let mut responses_by_id: std::collections::HashMap<
                    String,
                    std::collections::VecDeque<PendingFnResponse>,
                > = std::collections::HashMap::new();
                for resp in std::mem::take(pending_fn_responses) {
                    if !resp.tool_use_id.is_empty() {
                        responses_by_id
                            .entry(resp.tool_use_id.clone())
                            .or_default()
                            .push_back(resp);
                    }
                }
                let mut first_kept_call = true;
                for call in model_calls {
                    let Some(resp) = (!call.tool_use_id.is_empty())
                        .then(|| {
                            responses_by_id
                                .get_mut(&call.tool_use_id)
                                .and_then(|q| q.pop_front())
                        })
                        .flatten()
                    else {
                        continue;
                    };
                    let thought_signature = if strip_thought_signatures {
                        first_kept_call.then(|| SKIP_THOUGHT_SIGNATURE_VALIDATOR.to_string())
                    } else {
                        call.thought_signature.or_else(|| {
                            first_kept_call.then(|| SKIP_THOUGHT_SIGNATURE_VALIDATOR.to_string())
                        })
                    };
                    first_kept_call = false;
                    model_parts.push(GeminiPart::FunctionCall {
                        function_call: GeminiFunctionCall {
                            id: call.explicit_call_id.clone(),
                            name: call.name.clone(),
                            args: call.args,
                        },
                        thought_signature,
                    });
                    let (fn_name, response_id) = if resp.has_native_meta {
                        let name = resp.native_name.unwrap_or_else(|| {
                            if call.name.is_empty() {
                                "function".to_string()
                            } else {
                                call.name
                            }
                        });
                        (name, resp.native_id)
                    } else {
                        let name = if call.name.is_empty() {
                            "function".to_string()
                        } else {
                            call.name
                        };
                        (name, call.explicit_call_id)
                    };
                    matched_responses.push(GeminiPart::FunctionResponse {
                        function_response: GeminiFunctionResponse {
                            id: response_id,
                            name: fn_name,
                            response: resp.response,
                        },
                    });
                }
                if model_parts
                    .iter()
                    .any(|part| !matches!(part, GeminiPart::Thought { .. }))
                {
                    push_gemini_parts(contents, "model", model_parts);
                }
            } else {
                pending_fn_responses.clear();
            }
            push_gemini_parts(contents, "user", matched_responses);
            push_gemini_parts(contents, "user", std::mem::take(pending_user_parts));
        };

    for msg in &filtered_conversation_messages {
        let role = match msg.role {
            Role::User | Role::System => "user",
            Role::Assistant => "model",
        };

        let name_prefix = msg.name.as_deref();
        let mut is_first_text = true;
        let has_tool_use = msg
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolUse { .. }));
        let has_google_reasoning_blocks = msg.content.iter().any(|b| {
            matches!(
                b,
                ContentBlock::ProviderReasoning { provider, .. } if provider == "google"
            )
        });
        let mut non_call_parts: Vec<GeminiPart> = Vec::new();
        let mut model_calls: Vec<PendingModelCall> = Vec::new();
        if msg.role == Role::Assistant
            && !has_google_reasoning_blocks
            && let Some(reasoning) = msg
                .reasoning_content
                .as_ref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        {
            non_call_parts.push(GeminiPart::Thought {
                thought: true,
                text: reasoning.to_string(),
                thought_signature: has_tool_use
                    .then(|| "skip_thought_signature_validator".to_string()),
            });
        }
        for block in &msg.content {
            match block {
                ContentBlock::ProviderReasoning { provider, block } => {
                    if provider != "google" || msg.role != Role::Assistant {
                        continue;
                    }
                    let text = block
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let sig = if strip_thought_signatures {
                        None
                    } else {
                        thought_signature(Some(block)).filter(|s| {
                            !signatures::is_known_foreign_thought_signature(endpoint_key, s)
                        })
                    };
                    if text.is_empty() && sig.is_none() {
                        continue;
                    }
                    non_call_parts.push(GeminiPart::Thought {
                        thought: true,
                        text,
                        thought_signature: sig,
                    });
                }
                ContentBlock::Text { text, .. } => {
                    let text = if is_first_text {
                        is_first_text = false;
                        if let Some(name) = name_prefix {
                            format!("[{}]: {}", name, text)
                        } else {
                            text.clone()
                        }
                    } else {
                        text.clone()
                    };
                    non_call_parts.push(GeminiPart::Text {
                        text,
                        thought_signature: None,
                    });
                }
                ContentBlock::Image { source } => match source.clone().into_normalized() {
                    ImageSource::Base64 { media_type, data } => {
                        non_call_parts.push(GeminiPart::InlineData {
                            inline_data: GeminiBlob {
                                mime_type: media_type,
                                data,
                            },
                        });
                    }
                    ImageSource::Url { url, media_type } => {
                        non_call_parts.push(GeminiPart::FileData {
                            file_data: GeminiFileData {
                                mime_type: media_type.unwrap_or_else(|| {
                                    crate::inference::media_type_from_path_or_url(&url)
                                        .unwrap_or("image/jpeg")
                                        .into()
                                }),
                                file_uri: url,
                            },
                        });
                    }
                },
                ContentBlock::ToolUse {
                    id,
                    name,
                    input,
                    provider_metadata,
                } => {
                    if role == "model" {
                        let args = match input {
                            Value::Object(_) => input.clone(),
                            Value::String(raw) => serde_json::Deserializer::from_str(raw)
                                .into_iter::<Value>()
                                .find_map(|v| v.ok().filter(Value::is_object))
                                .unwrap_or_else(|| serde_json::json!({ "_raw": raw })),
                            other => serde_json::json!({ "_raw": other }),
                        };
                        model_calls.push(PendingModelCall {
                            tool_use_id: id.clone(),
                            explicit_call_id: explicit_gemini_call_id(provider_metadata.as_ref())
                                .map(str::to_string),
                            name: name.clone(),
                            args,
                            thought_signature: (!strip_thought_signatures)
                                .then(|| thought_signature(provider_metadata.as_ref()))
                                .flatten()
                                .filter(|s| {
                                    !signatures::is_known_foreign_thought_signature(endpoint_key, s)
                                }),
                        });
                    }
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                    provider_metadata,
                    ..
                } => {
                    if role == "user" {
                        let native_response = provider_metadata
                            .as_ref()
                            .and_then(|m| m.get("geminiFunctionResponse"));
                        let native_name = native_response
                            .and_then(|n| n.get("name"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let native_id = native_response
                            .and_then(|n| n.get("id"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let response_value = if native_response.is_some() {
                            serde_json::from_str::<Value>(content)
                                .ok()
                                .filter(Value::is_object)
                                .unwrap_or_else(|| serde_json::json!({ "result": content }))
                        } else {
                            serde_json::json!({ "result": content })
                        };
                        pending_fn_responses.push(PendingFnResponse {
                            tool_use_id: tool_use_id.clone(),
                            native_name,
                            native_id,
                            has_native_meta: native_response.is_some(),
                            response: response_value,
                        });
                    }
                }
            }
        }

        if role == "user" {
            pending_user_parts.extend(non_call_parts);
        } else if !non_call_parts.is_empty() || !model_calls.is_empty() {
            if pending_model_parts.is_some()
                && pending_fn_responses.is_empty()
                && pending_user_parts.is_empty()
            {
                if let Some((prev_parts, prev_calls)) = pending_model_parts.as_mut() {
                    prev_parts.extend(non_call_parts);
                    prev_calls.extend(model_calls);
                }
            } else {
                flush_pending_window(
                    &mut contents,
                    &mut pending_model_parts,
                    &mut pending_fn_responses,
                    &mut pending_user_parts,
                );
                pending_model_parts = Some((non_call_parts, model_calls));
            }
        }
    }
    flush_pending_window(
        &mut contents,
        &mut pending_model_parts,
        &mut pending_fn_responses,
        &mut pending_user_parts,
    );
    while !contents.is_empty()
        && (contents[0].role == "model" || contents[0].parts.iter().any(is_function_response_part))
    {
        contents.remove(0);
    }
    if contents.is_empty() || contents.last().is_some_and(|last| last.role == "model") {
        contents.push(GeminiContent {
            role: "user".into(),
            parts: vec![GeminiPart::Text {
                text: TRAILING_MODEL_CONTINUATION_TEXT.into(),
                thought_signature: None,
            }],
        });
    }

    // System instruction: use request.system when set, or contiguous leading Role::System blocks.
    let mut system_parts: Vec<GeminiPart> = Vec::new();
    if let Some(s) = request.system.as_ref().filter(|s| !s.trim().is_empty()) {
        system_parts.push(GeminiPart::Text {
            text: s.clone(),
            thought_signature: None,
        });
    } else {
        system_parts.extend(
            leading_system_texts
                .into_iter()
                .map(|text| GeminiPart::Text {
                    text,
                    thought_signature: None,
                }),
        );
    }
    let system_instruction = (!system_parts.is_empty()).then_some(GeminiContent {
        role: "user".into(),
        parts: system_parts,
    });

    // Tools
    let mut tool_entries: Vec<Value> = Vec::new();
    if let Some(core_tools) = request.core_tools.as_ref().filter(|t| !t.is_empty()) {
        let decl = GeminiTool {
            function_declarations: core_tools
                .iter()
                .map(|t| {
                    let mut params = t.input_schema.clone();
                    sanitize_gemini_schema(&mut params);
                    GeminiFunctionDeclaration {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        parameters: params,
                    }
                })
                .collect(),
        };
        if let Ok(val) = serde_json::to_value(decl) {
            tool_entries.push(val);
        }
    }
    if let Some(extra_tools) = config_obj
        .and_then(|c| c.get("gemini_extra_tools"))
        .and_then(Value::as_array)
    {
        tool_entries.extend(extra_tools.iter().cloned());
    }
    let tools = (!tool_entries.is_empty()).then_some(tool_entries);

    // Tool config
    let explicit_allowed_fns = config_obj
        .and_then(|c| c.get("gemini_allowed_function_names"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let tool_config = request.tool_choice.as_ref().map(|tc| {
        let mode = match tc {
            ToolChoice::Auto => "AUTO",
            ToolChoice::Required => "ANY",
            ToolChoice::None => "NONE",
            ToolChoice::Tool { .. } => "ANY",
        };
        GeminiToolConfig {
            function_calling_config: GeminiFunctionCallingConfig {
                mode: mode.into(),
                allowed_function_names: explicit_allowed_fns.or_else(|| match tc {
                    ToolChoice::Tool { name } => Some(vec![name.clone()]),
                    _ => None,
                }),
            },
        }
    });

    // Generation config
    let explicit_thinking_config = config_obj
        .and_then(|c| c.get("gemini_thinking_config"))
        .filter(|v| !v.is_null())
        .cloned();
    let thinking_config = explicit_thinking_config.or_else(|| {
        adaptive::resolve_thinking_config(request).and_then(|cfg| serde_json::to_value(cfg).ok())
    });
    let generation_extra = config_obj
        .and_then(|c| c.get("gemini_generation_config_extra"))
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .cloned();
    let generation_config = GeminiGenerationConfig {
        max_output_tokens: request.max_tokens,
        temperature: request.temperature,
        top_p: request.top_p,
        top_k: request.top_k,
        presence_penalty: request.presence_penalty,
        frequency_penalty: request.frequency_penalty,
        seed: request.seed,
        candidate_count: request.n,
        stop_sequences: request.stop_sequences.clone(),
        thinking_config,
        extra: generation_extra,
    };

    let safety_settings = config_obj
        .and_then(|c| c.get("gemini_safety_settings"))
        .filter(|v| !v.is_null())
        .cloned();
    let cached_content = config_obj
        .and_then(|c| c.get("gemini_cached_content"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    GeminiRequest {
        contents,
        system_instruction,
        tools,
        tool_config,
        safety_settings,
        cached_content,
        generation_config,
    }
}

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

    // Check for error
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
        events.push(Ok(ProviderChunk::Error {
            error_type,
            message,
        }));
        return events;
    }

    // Parse candidates
    let Some(candidates) = json["candidates"].as_array() else {
        return events;
    };
    if candidates.is_empty() {
        return events;
    }

    let candidate = &candidates[0];
    let content = &candidate["content"];
    let Some(parts) = content["parts"].as_array() else {
        return events;
    };

    for (idx, part) in parts.iter().enumerate() {
        // Thought / Text content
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

        // Function call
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

    // Check for finish reason
    if let Some(finish_reason) = candidate["finishReason"].as_str() {
        let reason = match finish_reason {
            "STOP" => ProviderFinishReason::Stop,
            "MAX_TOKENS" => ProviderFinishReason::Length,
            _ => ProviderFinishReason::Stop,
        };

        // Get usage from usageMetadata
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
        input_tokens: usage["promptTokenCount"].as_u64().unwrap_or(0),
        output_tokens: usage["candidatesTokenCount"].as_u64().unwrap_or(0),
        total_tokens: usage["totalTokenCount"].as_u64(),
        cache_read_input_tokens: usage["cachedContentTokenCount"].as_u64().unwrap_or(0),
        cache_creation_input_tokens: 0,
        reasoning_tokens: usage["thoughtsTokenCount"].as_u64().unwrap_or(0),
        cost_usd: None,
    }
}
