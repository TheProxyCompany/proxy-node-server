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
        let mut text_signature = None;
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
                    if text.is_empty() && block["thought"] != true && sig.is_some() {
                        text_signature = sig;
                        continue;
                    }
                    if text.is_empty() && sig.is_none() {
                        continue;
                    }
                    non_call_parts.push(GeminiPart::Thought {
                        thought: true,
                        text,
                        thought_signature: sig,
                    });
                }
                ContentBlock::ResponsesItem { .. } => {}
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
                        thought_signature: text_signature.take(),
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

        if let Some(sig) = text_signature {
            if let Some(GeminiPart::Text {
                thought_signature, ..
            }) = non_call_parts
                .iter_mut()
                .rev()
                .find(|p| matches!(p, GeminiPart::Text { .. }))
            {
                *thought_signature = Some(sig);
            } else {
                non_call_parts.push(GeminiPart::Thought {
                    thought: true,
                    text: String::new(),
                    thought_signature: Some(sig),
                });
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
    let orphan_count = contents
        .iter()
        .take_while(|turn| {
            turn.role == "model" || turn.parts.first().is_some_and(is_function_response_part)
        })
        .count();
    contents.drain(..orphan_count);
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

pub use super::sse::{parse_sse_event, parse_usage_metadata};
