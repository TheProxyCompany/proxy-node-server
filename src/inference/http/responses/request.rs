use super::parse::{
    ParsedToolChoice, normalize_reasoning_effort, parse_responses_tool_choice, parse_role,
    parse_tool_input_object, parse_tools, response_content_to_blocks, tool_call_to_block,
    tool_output_value_to_blocks,
};
use super::{ReasoningValue, ResponsesRequestBody};
use crate::inference::responses_wire::{
    FunctionCallOutputContent, ResponseInputItem, ResponsesInput,
};
use crate::inference::{ApiFormat, ContentBlock, InferenceRequest, Message, Role};
use serde_json::{Value, json};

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
    let messages = if let Some(chat_msgs) = &request.messages {
        chat_msgs
            .iter()
            .map(crate::inference::http::chat::request::ChatMessage::to_inference_message)
            .collect::<Result<Vec<_>, _>>()?
    } else if let Some(raw_input) = &request.input {
        let parsed: ResponsesInput =
            serde_json::from_value(raw_input.clone()).map_err(|error| error.to_string())?;
        responses_input_to_messages(&parsed, raw_input.as_array().map(Vec::as_slice))?
    } else {
        return Err("Responses request requires 'input' or 'messages'".to_string());
    };
    if messages.is_empty() {
        return Err("Responses input must include at least one message".to_string());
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
    let tools = request
        .tools
        .as_ref()
        .map(|tools| parse_tools(tools))
        .transpose()?;
    let native_responses = model.model.api_format == ApiFormat::Responses
        && model.model.auth_provider.as_deref() != Some("orchard")
        && model.model.target_device.is_none();
    let route_label = if model.model.auth_provider.as_deref() == Some("orchard")
        || model.model.target_device.is_some()
    {
        "Orchard"
    } else {
        model.model.api_format.name()
    };
    if !native_responses {
        crate::inference::reject_native_responses_items(&inference_request.messages, route_label)?;
    }
    if native_responses {
        inference_request.responses_tools = request.tools.clone();
    }
    inference_request.core_tools = tools.filter(|tools| !tools.is_empty());
    match request
        .tool_choice
        .as_ref()
        .filter(|choice| !choice.is_null())
        .map(parse_responses_tool_choice)
        .transpose()?
    {
        Some(ParsedToolChoice::Core {
            choice,
            responses_wire,
        }) => {
            inference_request.tool_choice = Some(choice);
            if native_responses {
                inference_request.responses_tool_choice = responses_wire;
            }
        }
        Some(ParsedToolChoice::Native(raw)) => {
            if !native_responses {
                return Err(format!(
                    "Native Responses tool_choice is not supported on {route_label} routes"
                ));
            }
            inference_request.responses_tool_choice = Some(raw);
        }
        None => {}
    }
    inference_request.response_format = request.text.clone();
    inference_request.reasoning = request
        .reasoning
        .as_ref()
        .and_then(ReasoningValue::enabled)
        .or_else(|| Some(reasoning_effort.is_some()));
    inference_request.reasoning_effort = reasoning_effort;
    inference_request.task_name = request.task.clone();
    inference_request.top_logprobs = request.top_logprobs;
    inference_request.parallel_tool_calls = request.parallel_tool_calls;
    if model.model.auth_provider.as_deref() == Some("proxy-credits")
        && model.model.api_format == ApiFormat::ChatCompletions
    {
        let mut config = inference_request
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(format) = request.text.as_ref().and_then(|text| text.get("format")) {
            config.insert(
                "response_format".into(),
                if format["type"] == "json_schema" {
                    let mut schema = format.clone();
                    schema.as_object_mut().map(|f| f.remove("type"));
                    json!({"type":"json_schema","json_schema":schema})
                } else {
                    format.clone()
                },
            );
        }
        if !config.is_empty() {
            inference_request.model.request_config = Some(Value::Object(config));
        }
    }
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

    Ok(inference_request)
}

fn responses_input_to_messages(
    input: &ResponsesInput,
    raw_items: Option<&[Value]>,
) -> Result<Vec<Message>, String> {
    match input {
        ResponsesInput::Text(text) => Ok(vec![Message::user(text.clone())]),
        ResponsesInput::Items(items) => {
            let mut messages = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                let raw_is_error = raw_items
                    .and_then(|arr| arr.get(idx))
                    .and_then(|v| v.get("is_error"))
                    .and_then(Value::as_bool);
                match item {
                    ResponseInputItem::Message {
                        role,
                        content,
                        tool_calls,
                        tool_call_id,
                        name,
                        reasoning_content,
                    } => {
                        let normalized_role = role.trim().to_ascii_lowercase();
                        if normalized_role == "tool" {
                            let call_id = tool_call_id.as_deref().ok_or_else(|| {
                                "tool messages must include tool_call_id".to_string()
                            })?;
                            let blocks =
                                tool_output_value_to_blocks(call_id, content, raw_is_error)?;
                            messages.push(Message {
                                role: Role::User,
                                name: None,
                                reasoning_content: None,
                                content: blocks,
                            });
                            continue;
                        }

                        let mut content_blocks = response_content_to_blocks(content)?;
                        if let Some(tool_calls) = tool_calls {
                            for tool_call in tool_calls {
                                if let Some(block) = tool_call_to_block(tool_call)? {
                                    content_blocks.push(block);
                                }
                            }
                        }
                        let role = parse_role(role)?;
                        append_assistant_history(
                            &mut messages,
                            Message {
                                name: name.clone().filter(|s| !s.is_empty()),
                                reasoning_content: reasoning_content
                                    .clone()
                                    .filter(|s| role == Role::Assistant && !s.is_empty()),
                                role,
                                content: content_blocks,
                            },
                        );
                    }
                    ResponseInputItem::FunctionCall {
                        call_id,
                        name,
                        arguments,
                    }
                    | ResponseInputItem::CustomToolCall {
                        call_id,
                        name,
                        input: arguments,
                    } => {
                        append_assistant_history(
                            &mut messages,
                            Message {
                                role: Role::Assistant,
                                name: None,
                                reasoning_content: None,
                                content: vec![ContentBlock::ToolUse {
                                    id: call_id.clone(),
                                    name: name.clone(),
                                    input: if matches!(
                                        item,
                                        ResponseInputItem::CustomToolCall { .. }
                                    ) {
                                        json!({"input":arguments})
                                    } else {
                                        parse_tool_input_object(arguments)
                                    },
                                    provider_metadata: matches!(
                                        item,
                                        ResponseInputItem::CustomToolCall { .. }
                                    )
                                    .then(|| json!({"type":"custom_tool_call"})),
                                }],
                            },
                        );
                    }
                    ResponseInputItem::FunctionCallOutput { call_id, output }
                    | ResponseInputItem::CustomToolCallOutput { call_id, output } => {
                        let blocks = match output {
                            FunctionCallOutputContent::Text(text) => tool_output_value_to_blocks(
                                call_id,
                                &Value::String(text.clone()),
                                raw_is_error,
                            )?,
                            FunctionCallOutputContent::Content(parts) => {
                                tool_output_value_to_blocks(
                                    call_id,
                                    &Value::Array(parts.clone()),
                                    raw_is_error,
                                )?
                            }
                        };
                        messages.push(Message {
                            role: Role::User,
                            name: None,
                            reasoning_content: None,
                            content: blocks,
                        });
                    }
                    ResponseInputItem::Reasoning {
                        summary,
                        content,
                        provider_metadata,
                        ..
                    } => {
                        let blocks =
                            crate::inference::provider_reasoning_blocks(provider_metadata.as_ref())
                                .map_err(|error| error.to_string())?;
                        let text = summary
                            .iter()
                            .flatten()
                            .chain(content.iter().flatten())
                            .filter_map(|item| item.get("text").and_then(Value::as_str))
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n");
                        let reasoning_content = (!text.is_empty()).then_some(text);
                        if blocks.is_empty() && reasoning_content.is_none() {
                            continue;
                        }
                        append_assistant_history(
                            &mut messages,
                            Message {
                                role: Role::Assistant,
                                name: None,
                                reasoning_content,
                                content: blocks,
                            },
                        );
                    }
                    // This surface does not carry a record to the engine; the turn
                    // renders from the text items that follow it.
                    ResponseInputItem::Generation { .. } => {}
                    ResponseInputItem::Other(value) => {
                        let kind = value
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if !crate::inference::responses_wire::is_hosted_response_item(kind) {
                            return Err(format!("Unsupported Responses input item type '{kind}'"));
                        }
                        messages.push(Message {
                            role: Role::Assistant,
                            name: None,
                            reasoning_content: None,
                            content: vec![ContentBlock::ResponsesItem {
                                item: value.clone(),
                            }],
                        });
                    }
                }
            }
            Ok(messages)
        }
    }
}

fn append_assistant_history(messages: &mut Vec<Message>, message: Message) {
    if message.role == Role::Assistant
        && let Some(previous) = messages.last_mut().filter(|previous| {
            previous.role == Role::Assistant
                && previous
                    .name
                    .as_ref()
                    .zip(message.name.as_ref())
                    .is_none_or(|(a, b)| a == b)
                && !(previous.reasoning_content.is_some() && message.reasoning_content.is_some())
                && (previous.reasoning_content.is_some()
                    || previous
                        .content
                        .iter()
                        .any(|block| matches!(block, ContentBlock::ProviderReasoning { .. })))
        })
    {
        if previous.name.is_none() {
            previous.name = message.name;
        }
        if previous.reasoning_content.is_none() {
            previous.reasoning_content = message.reasoning_content;
        }
        previous.content.extend(message.content);
        return;
    }
    messages.push(message);
}
