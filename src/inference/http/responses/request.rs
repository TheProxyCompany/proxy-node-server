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
