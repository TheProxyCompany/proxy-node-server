//! Tool pairing, tool declaration, and generationConfig helpers for Gemini HTTP ingress.

use serde_json::{Map, Value, json};

use crate::inference::cloud::generate_content::sanitize_gemini_schema;
use crate::inference::{ApiFormat, ContentBlock, InferenceRequest, ModelId, Tool, ToolChoice};

pub(super) struct PendingToolCall {
    pub(super) internal_id: String,
    pub(super) name: String,
    pub(super) wire_id: Option<String>,
    pub(super) matched: bool,
}

pub(super) struct PendingToolResponse {
    pub(super) name: String,
    pub(super) wire_id: Option<String>,
}
pub(super) fn requires_tool_call_pairing(model: &ModelId) -> bool {
    if model.api_format != ApiFormat::GenerateContent {
        return true;
    }
    if model
        .fallback_route
        .as_ref()
        .is_some_and(|fb| fb.api_format != ApiFormat::GenerateContent)
    {
        return true;
    }
    if let Ok(paid) = crate::inference::proxy_credits::paid_model(model)
        && paid.api_format != ApiFormat::GenerateContent
    {
        return true;
    }
    false
}

pub(super) fn ensure_no_unmatched_calls(
    pending_calls: &[PendingToolCall],
    requires_call_pairing: bool,
) -> Result<(), String> {
    if !requires_call_pairing {
        return Ok(());
    }
    if let Some(unmatched) = pending_calls.iter().find(|c| !c.matched) {
        return match unmatched.wire_id.as_deref() {
            Some(wid) => Err(format!(
                "functionCall '{}' with id '{}' has no matching functionResponse before next turn",
                unmatched.name, wid
            )),
            None => Err(format!(
                "functionCall '{}' has no matching functionResponse before next turn",
                unmatched.name
            )),
        };
    }
    Ok(())
}

pub(super) fn parse_gemini_tools(
    tools_val: &Value,
    request: &mut InferenceRequest,
    config: &mut Map<String, Value>,
) -> Result<(), String> {
    let tools_arr = tools_val.as_array().ok_or("tools must be an array")?;
    let mut core_tools = Vec::new();
    let mut extra_tools = Vec::new();
    for tool_entry in tools_arr {
        if let Some(decls) = tool_entry
            .get("functionDeclarations")
            .or_else(|| tool_entry.get("function_declarations"))
            .and_then(Value::as_array)
        {
            for decl in decls {
                let name = decl
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("functionDeclaration.name is required")?;
                let description = decl
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let input_schema = decl
                    .get("parameters")
                    .or_else(|| decl.get("parametersJsonSchema"))
                    .or_else(|| decl.get("parameters_json_schema"))
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
                core_tools.push(Tool {
                    name: name.to_string(),
                    description: description.to_string(),
                    input_schema,
                });
            }
            let mut rest = tool_entry.as_object().cloned().unwrap_or_default();
            rest.remove("functionDeclarations");
            rest.remove("function_declarations");
            if !rest.is_empty() {
                extra_tools.push(Value::Object(rest));
            }
        } else {
            extra_tools.push(tool_entry.clone());
        }
    }
    if !core_tools.is_empty() {
        *request = request.clone().with_core_tools(core_tools);
    }
    if !extra_tools.is_empty() {
        config.insert("gemini_extra_tools".to_string(), Value::Array(extra_tools));
    }
    Ok(())
}

pub(super) fn parse_function_calling_config(
    fc_cfg: &Value,
    request: &mut InferenceRequest,
    config: &mut Map<String, Value>,
) -> Result<(), String> {
    let mode = fc_cfg
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("AUTO")
        .to_ascii_uppercase();
    let allowed = fc_cfg
        .get("allowedFunctionNames")
        .or_else(|| fc_cfg.get("allowed_function_names"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    request.tool_choice = Some(match mode.as_str() {
        "AUTO" | "MODE_UNSPECIFIED" => ToolChoice::Auto,
        "NONE" => ToolChoice::None,
        "ANY" | "VALIDATED" => {
            if allowed.len() == 1 {
                ToolChoice::Tool {
                    name: allowed[0].clone(),
                }
            } else {
                if allowed.len() > 1 {
                    config.insert("gemini_allowed_function_names".to_string(), json!(allowed));
                }
                ToolChoice::Required
            }
        }
        other => return Err(format!("Unsupported functionCallingConfig.mode '{other}'")),
    });
    Ok(())
}

pub(super) fn parse_system_instruction(value: &Value) -> Result<String, String> {
    if let Some(s) = value.as_str() {
        return Ok(s.to_string());
    }
    let parts = value
        .get("parts")
        .and_then(Value::as_array)
        .ok_or("systemInstruction must be a string or an object with a parts array")?;
    let mut texts = Vec::with_capacity(parts.len());
    for part in parts {
        if let Some(t) = part.get("text").and_then(Value::as_str) {
            texts.push(t);
        }
    }
    Ok(texts.join("\n"))
}

pub(super) fn apply_generation_config(
    request: &mut InferenceRequest,
    config: &mut Map<String, Value>,
    gen_cfg: &Map<String, Value>,
) -> Result<(), String> {
    if let Some(max_out) = gen_cfg
        .get("maxOutputTokens")
        .or_else(|| gen_cfg.get("max_output_tokens"))
        .filter(|v| !v.is_null())
    {
        let n = max_out
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or("generationConfig.maxOutputTokens must be a positive integer")?;
        request.max_tokens = Some(n);
    }
    request.temperature = gen_cfg
        .get("temperature")
        .and_then(Value::as_f64)
        .map(|v| v as f32);
    request.top_p = gen_cfg
        .get("topP")
        .or_else(|| gen_cfg.get("top_p"))
        .and_then(Value::as_f64)
        .map(|v| v as f32);
    request.top_k = gen_cfg
        .get("topK")
        .or_else(|| gen_cfg.get("top_k"))
        .and_then(Value::as_i64)
        .map(|v| v as i32);
    request.presence_penalty = gen_cfg
        .get("presencePenalty")
        .or_else(|| gen_cfg.get("presence_penalty"))
        .and_then(Value::as_f64);
    request.frequency_penalty = gen_cfg
        .get("frequencyPenalty")
        .or_else(|| gen_cfg.get("frequency_penalty"))
        .and_then(Value::as_f64);
    request.seed = gen_cfg.get("seed").and_then(Value::as_u64);
    request.n = gen_cfg
        .get("candidateCount")
        .or_else(|| gen_cfg.get("candidate_count"))
        .and_then(Value::as_i64)
        .map(|v| v as i32);
    if let Some(stops) = gen_cfg
        .get("stopSequences")
        .or_else(|| gen_cfg.get("stop_sequences"))
        .filter(|v| !v.is_null())
    {
        request.stop_sequences = Some(
            serde_json::from_value(stops.clone())
                .map_err(|_| "generationConfig.stopSequences must be an array of strings")?,
        );
    }

    if let Some(thinking) = gen_cfg
        .get("thinkingConfig")
        .or_else(|| gen_cfg.get("thinking_config"))
        .filter(|v| !v.is_null())
    {
        let mut normalized_thinking = Map::new();
        if let Some(inc) = thinking
            .get("includeThoughts")
            .or_else(|| thinking.get("include_thoughts"))
            .and_then(Value::as_bool)
        {
            normalized_thinking.insert("includeThoughts".to_string(), json!(inc));
        }
        if let Some(level) = thinking
            .get("thinkingLevel")
            .or_else(|| thinking.get("thinking_level"))
            .and_then(Value::as_str)
        {
            normalized_thinking.insert("thinkingLevel".to_string(), json!(level));
            request.reasoning = Some(!level.eq_ignore_ascii_case("NONE"));
            request.reasoning_effort = Some(level.to_ascii_lowercase());
        }
        if let Some(budget) = thinking
            .get("thinkingBudget")
            .or_else(|| thinking.get("thinking_budget"))
            .and_then(Value::as_i64)
        {
            normalized_thinking.insert("thinkingBudget".to_string(), json!(budget));
            request.reasoning = Some(budget != 0);
        } else if request.reasoning.is_none() {
            request.reasoning = Some(true);
        }
        config.insert(
            "gemini_thinking_config".to_string(),
            Value::Object(normalized_thinking),
        );
    }

    let mut extra = Map::new();
    for (camel, snake) in [
        ("responseMimeType", "response_mime_type"),
        ("responseJsonSchema", "response_json_schema"),
        ("responseModalities", "response_modalities"),
        ("mediaResolution", "media_resolution"),
        ("speechConfig", "speech_config"),
    ] {
        if let Some(v) = gen_cfg
            .get(camel)
            .or_else(|| gen_cfg.get(snake))
            .filter(|v| !v.is_null())
        {
            extra.insert(camel.to_string(), v.clone());
        }
    }
    if let Some(schema) = gen_cfg
        .get("responseSchema")
        .or_else(|| gen_cfg.get("response_schema"))
        .filter(|v| !v.is_null())
    {
        let mut sanitized = schema.clone();
        sanitize_gemini_schema(&mut sanitized);
        extra.insert("responseSchema".to_string(), sanitized);
    }
    if !extra.is_empty() {
        config.insert(
            "gemini_generation_config_extra".to_string(),
            Value::Object(extra),
        );
    }
    Ok(())
}

pub(super) fn pair_turn_responses(
    content: &mut [ContentBlock],
    turn_responses: &[(usize, PendingToolResponse)],
    pending_calls: &mut [PendingToolCall],
    next_call_seq: &mut usize,
    requires_call_pairing: bool,
) -> Result<(), String> {
    let mut assigned: Vec<Option<String>> = vec![None; turn_responses.len()];

    for (resp_idx, (_, resp)) in turn_responses.iter().enumerate() {
        let Some(ref wid) = resp.wire_id else {
            continue;
        };
        if let Some(call) = pending_calls.iter_mut().find(|c| {
            !c.matched && c.name == resp.name && c.wire_id.as_deref() == Some(wid.as_str())
        }) {
            call.matched = true;
            assigned[resp_idx] = Some(call.internal_id.clone());
        }
    }

    for (resp_idx, (_, resp)) in turn_responses.iter().enumerate() {
        if resp.wire_id.is_some() || assigned[resp_idx].is_some() {
            continue;
        }
        if let Some(call) = pending_calls
            .iter_mut()
            .find(|c| !c.matched && c.name == resp.name)
        {
            call.matched = true;
            assigned[resp_idx] = Some(call.internal_id.clone());
        }
    }

    for (resp_idx, (slot, resp)) in turn_responses.iter().enumerate() {
        let resolved_id = match assigned[resp_idx].take() {
            Some(id) => id,
            None if requires_call_pairing => {
                return match resp.wire_id.as_deref() {
                    Some(wid) => Err(format!(
                        "functionResponse for '{}' with id '{}' has no matching functionCall in contents",
                        resp.name, wid
                    )),
                    None => Err(format!(
                        "functionResponse for '{}' has no matching functionCall in contents",
                        resp.name
                    )),
                };
            }
            None => {
                let idx = *next_call_seq;
                *next_call_seq += 1;
                format!("gemini_call_{idx}")
            }
        };
        if let ContentBlock::ToolResult { tool_use_id, .. } = &mut content[*slot] {
            *tool_use_id = resolved_id;
        }
    }

    Ok(())
}
