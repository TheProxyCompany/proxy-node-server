use super::*;
use super::{chat_input::parse_chat_messages_input, input::responses_input_to_messages};
fn can_reach_native_responses(model: &ModelId) -> bool {
    let is_local = model
        .auth_provider
        .as_deref()
        .is_some_and(crate::inference::proxy_credits::is_local_auth_provider)
        || model.target_device.is_some();
    if is_local {
        return false;
    }
    if model.api_format == ApiFormat::Responses {
        return true;
    }
    if model
        .fallback_route
        .as_ref()
        .is_some_and(|fb| fb.api_format == ApiFormat::Responses)
    {
        return true;
    }
    crate::inference::proxy_credits::paid_model(model)
        .is_ok_and(|paid| paid.api_format == ApiFormat::Responses)
}

pub(super) fn build_inference_request(
    model: &crate::inference::http::ReadyModel,
    request: &ResponsesRequestBody,
) -> Result<InferenceRequest, String> {
    validate_persistent(&model.model, request)?;
    let reasoning_effort = match request
        .reasoning
        .as_ref()
        .map(ReasoningValue::normalized_effort)
        .transpose()?
        .flatten()
    {
        Some(effort) => Some(effort),
        None => request
            .reasoning_effort
            .as_deref()
            .map(normalize_reasoning_effort)
            .transpose()?
            .flatten(),
    };

    let mut tools_and_choice =
        parse_tools_and_choice(request.tools.as_deref(), request.tool_choice.as_ref())?;
    let response_format = parse_text_format(request.text.as_ref())?;

    let mut wire_input = Vec::new();
    let mut media_slots = HashMap::new();
    let mut unrepresentable_input: Option<String> = None;

    let messages = if let Some(chat_msgs) = &request.messages {
        parse_chat_messages_input(
            chat_msgs,
            &mut tools_and_choice.registry,
            &mut wire_input,
            &mut media_slots,
        )?
    } else if let Some(raw_input) = &request.input {
        responses_input_to_messages(
            raw_input,
            &mut tools_and_choice.registry,
            &mut wire_input,
            &mut media_slots,
            &mut unrepresentable_input,
        )?
    } else {
        return Err("Responses request requires 'input' or 'messages'".to_string());
    };

    if wire_input.is_empty() && messages.is_empty() {
        return Err("Responses input must include at least one item".to_string());
    }

    let prev_resp_reason = request
        .previous_response_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|_| "previous_response_id requires a native Responses route".to_string());
    let empty_translated_reason = (messages.is_empty() && !wire_input.is_empty())
        .then(|| "Responses input must include at least one representable message".to_string());

    let unrepresentable_on_translated = tools_and_choice
        .unrepresentable_reason
        .or(unrepresentable_input)
        .or(prev_resp_reason)
        .or(empty_translated_reason);

    if !can_reach_native_responses(&model.model) {
        if let Some(reason) = &unrepresentable_on_translated {
            return Err(reason.clone());
        }
        if messages.is_empty() {
            return Err(
                "Responses input must include at least one representable message".to_string(),
            );
        }
    }

    let mut inference_request = InferenceRequest::new(model.model.clone(), messages);
    if let Some(instructions) = request.instructions.clone() {
        inference_request.system = Some(instructions);
    }
    if let Some(max_output_tokens) = request.max_output_tokens {
        if max_output_tokens < 1 {
            return Err("max_output_tokens must be at least 1.".to_string());
        }
        inference_request.max_tokens = Some(max_output_tokens as u32);
    }
    inference_request.temperature = request.temperature.map(|value| value as f32);
    inference_request.top_p = request.top_p.map(|value| value as f32);
    inference_request.top_k = request.top_k;
    inference_request.min_p = request.min_p;
    inference_request.frequency_penalty = request.frequency_penalty;
    inference_request.presence_penalty = request.presence_penalty;
    inference_request.core_tools = tools_and_choice.core_tools;
    inference_request.tool_choice = tools_and_choice.tool_choice;
    inference_request.response_format = response_format;
    inference_request.reasoning = request
        .reasoning
        .as_ref()
        .and_then(ReasoningValue::enabled)
        .or_else(|| Some(reasoning_effort.is_some()));
    inference_request.reasoning_effort = reasoning_effort;
    inference_request.task_name = request.task.clone();
    inference_request.top_logprobs = request.top_logprobs;
    inference_request.parallel_tool_calls = request.parallel_tool_calls;

    if let Some(cache_control) = request.cache_control.as_ref().filter(|value| {
        !value.is_null()
            && crate::inference::anthropic_reasoning::is_anthropic_model(&model.model.name)
    }) {
        let mut config = inference_request
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        config.insert("cache_control".into(), cache_control.clone());
        inference_request.model.request_config = Some(Value::Object(config));
    }

    let _ = &request.stream_options;
    let mut fields = json!({
        "tools": tools_and_choice.native_tools,
        "tool_choice": tools_and_choice.native_tool_choice,
        "text": request.text,
        "include": request.include,
        "store": request.store,
        "prompt_cache_key": request.prompt_cache_key,
        "truncation": request.truncation,
        "previous_response_id": request.previous_response_id,
        "reasoning": request.reasoning.as_ref().map(ReasoningValue::as_response_value).transpose()?.flatten(),
        "metadata": request.metadata,
        "max_tool_calls": request.max_tool_calls,
        "background": request.background,
    });
    let mut fields_map = fields
        .as_object_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    fields_map.retain(|_, v| !v.is_null());

    inference_request.native_responses = Some(Arc::new(NativeResponses {
        fields: fields_map,
        input: (!wire_input.is_empty()).then_some(wire_input),
        media_slots,
        tool_registry: tools_and_choice.registry,
        unrepresentable_on_translated,
    }));
    Ok(inference_request)
}

// A hosted clock and a fixed deadline must survive native Responses replay together.
// Never translate this to a best-effort reasoning level on another provider.
fn validate_persistent(model: &ModelId, request: &ResponsesRequestBody) -> Result<(), String> {
    let Some(ReasoningValue::Object { effort, fields }) = &request.reasoning else {
        return Ok(());
    };
    let Some(mode) = fields.get("experimental").and_then(|v| v.get("persistent")) else {
        return Ok(());
    };
    if model.name != "gpt-6.3-astra"
        || model.api_format != ApiFormat::Responses
        || !can_reach_native_responses(model)
    {
        return Err("Persistent reasoning requires GPT-6.3 Astra on native Responses".into());
    }
    if mode.get("deadline").and_then(Value::as_str) != Some("24h") {
        return Err("Persistent reasoning requires deadline 24h".into());
    }
    if effort.is_some() || request.reasoning_effort.is_some() {
        return Err("Remove fixed reasoning effort when selecting persistent reasoning".into());
    }
    if !request
        .tools
        .iter()
        .flatten()
        .any(|tool| tool["type"] == "clock")
    {
        return Err("Persistent reasoning requires the hosted clock tool".into());
    }
    Ok(())
}

#[cfg(test)]
mod persistent_tests {
    use super::*;
    use crate::inference::http::ReadyModel;

    fn body() -> Value {
        json!({"model":"gpt-6.3-astra","input":"Compare two measurements.",
               "reasoning":{"experimental":{"persistent":{"deadline":"24h"}}},
               "tools":[{"type":"clock"}]})
    }
    fn build(id: ModelId, value: Value) -> Result<Value, String> {
        let model = ReadyModel {
            requested_id: id.name.clone(),
            model: id,
        };
        let req = build_inference_request(&model, &serde_json::from_value(value).unwrap())?;
        Ok(crate::inference::cloud::responses::build_request(&req))
    }
    #[test]
    fn clock_and_timing_items_round_trip() {
        let mut request = body();
        request["input"] = json!([
            {"type":"message","role":"user","content":"Measure."},
            {"type":"reasoning_deadline","deadline":"2026-12-16T00:00:00Z","reason":"activated"},
            {"type":"current_time_reminder","current_time":"2026-12-15T00:00:01Z"},
            {"type":"clock_call","call_id":"c1"},
            {"type":"clock_call_output","call_id":"c1","output":"2026-12-15T00:00:02Z"}
        ]);
        let out = build(ModelId::responses("gpt-6.3-astra"), request.clone()).unwrap();
        assert_eq!(out["reasoning"], request["reasoning"]);
        assert_eq!(out["tools"], request["tools"]);
        assert_eq!(
            out["input"].as_array().unwrap()[1..],
            request["input"].as_array().unwrap()[1..]
        );
    }
    #[test]
    fn reject_unsupported_combinations() {
        for model in [
            ModelId::orchard("gpt-6.3-astra"),
            ModelId::responses("other"),
            ModelId::chat_completions("gpt-6.3-astra"),
        ] {
            assert!(build(model, body()).is_err());
        }
        for (key, v) in [
            ("tools", json!([])),
            ("reasoning_effort", json!("high")),
            (
                "reasoning",
                json!({"effort":"high","experimental":{"persistent":{"deadline":"24h"}}}),
            ),
            (
                "reasoning",
                json!({"experimental":{"persistent":{"deadline":"1h"}}}),
            ),
        ] {
            let mut req = body();
            req[key] = v;
            assert!(build(ModelId::responses("gpt-6.3-astra"), req).is_err());
        }
    }
}
