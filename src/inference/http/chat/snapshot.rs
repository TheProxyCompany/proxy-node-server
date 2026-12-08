use super::*;

pub(crate) fn response_to_chat_choice(
    response: &ResponseObject,
    index: usize,
) -> ChatCompletionChoice {
    let details: Vec<Value> = response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::Reasoning(reasoning) => {
                reasoning.provider_metadata.as_ref()?["openrouter"]["reasoning_details"]
                    .as_array()
                    .cloned()
            }
            _ => None,
        })
        .flatten()
        .collect();
    let content = primary_response_text(response);
    let tool_calls = response_tool_calls(response);
    let thinking: Vec<Value> = if anthropic_reasoning::is_anthropic_model(&response.model) {
        response
            .output
            .iter()
            .filter_map(|item| match item {
                ResponseOutputItem::Reasoning(reasoning) => Some(reasoning),
                _ => None,
            })
            .flat_map(|reasoning| {
                anthropic_reasoning::blocks_from_metadata(reasoning.provider_metadata.as_ref())
            })
            .collect()
    } else {
        Vec::new()
    };
    let reasoning = response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::Reasoning(reasoning) if reasoning.provider_metadata.is_none() => {
                Some(crate::inference::reasoning_item_text(reasoning))
            }
            _ => None,
        })
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    ChatCompletionChoice {
        index,
        message: ChatMessageDelta {
            reasoning_content: (!reasoning.is_empty()).then_some(reasoning),
            generation: response
                .generation
                .clone()
                .filter(|_| response.status == crate::inference::OutputStatus::Completed),
            reasoning_details: (!details.is_empty()).then_some(details),
            extra_content: (!thinking.is_empty())
                .then(|| json!({"anthropic":{"thinking":thinking}})),
            role: Some("assistant".to_string()),
            content: (!content.is_empty()).then_some(content),
            tool_calls: (!tool_calls.is_empty()).then_some(tool_calls),
        },
        finish_reason: Some(finish_reason_for_output(
            &response.output,
            response.status,
            response
                .incomplete_details
                .as_ref()
                .map(|details| details.reason.as_str()),
        )),
        logprobs: None,
    }
}

pub(crate) fn primary_response_text(response: &ResponseObject) -> String {
    let mut text = String::new();
    for item in &response.output {
        if let ResponseOutputItem::Message(message) = item {
            for part in message
                .content
                .iter()
                .filter_map(|p| p.as_text().or_else(|| p.as_refusal()))
            {
                text.push_str(part);
            }
        }
    }
    text
}

pub(crate) fn response_tool_calls(response: &ResponseObject) -> Vec<ChatToolCall> {
    response
        .output
        .iter()
        .filter_map(|item| match item {
            ResponseOutputItem::CustomToolCall(call) => Some(ChatToolCall::from_call(
                None,
                call.call_id.clone(),
                call.name.clone(),
                serde_json::json!({"input":call.input}).to_string(),
                &response.model,
                None,
            )),
            ResponseOutputItem::FunctionCall(call) => Some(ChatToolCall::from_call(
                None,
                call.call_id.clone(),
                call.name.clone(),
                call.arguments.clone(),
                &response.model,
                call.metadata.as_ref(),
            )),
            _ => None,
        })
        .collect()
}

pub(crate) fn finish_reason_for_output(
    output: &[ResponseOutputItem],
    status: crate::inference::OutputStatus,
    incomplete_reason: Option<&str>,
) -> String {
    if output.iter().any(|item| {
        matches!(
            item,
            ResponseOutputItem::FunctionCall(_) | ResponseOutputItem::CustomToolCall(_)
        )
    }) {
        return "tool_calls".to_string();
    }
    match status {
        crate::inference::OutputStatus::Completed | crate::inference::OutputStatus::InProgress => {
            "stop".to_string()
        }
        crate::inference::OutputStatus::Incomplete => {
            incomplete_reason.unwrap_or("length").to_string()
        }
        crate::inference::OutputStatus::Failed => "error".to_string(),
    }
}

pub(crate) fn generate_chat_completion_id() -> String {
    format!("chatcmpl-{}", uuid::Uuid::new_v4().simple())
}

pub(crate) fn now_timestamp() -> i64 {
    chrono::Utc::now().timestamp()
}
