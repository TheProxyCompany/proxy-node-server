use super::*;
pub(super) fn build_responses_choice(response: &ResponseObject, wire_output: &Value) -> Value {
    let mut choice = serde_json::to_value(crate::inference::http::chat::response_to_chat_choice(
        response, 0,
    ))
    .unwrap_or_default();
    let Some(items) = wire_output.as_array() else {
        return choice;
    };
    let mut tool_calls = Vec::new();
    for item in items {
        match item["type"].as_str() {
            Some("function_call") => {
                let mut tc = json!({
                    "id": item["call_id"],
                    "type": "function",
                    "function": {
                        "name": item["name"],
                        "arguments": item["arguments"],
                    }
                });
                if let Some(sig) = crate::inference::cloud::chat_completions::signature(item) {
                    tc["extra_content"] = json!({"google": {"thought_signature": sig}});
                }
                if let Some(ns) = item.get("namespace").filter(|v| !v.is_null()) {
                    tc["namespace"] = ns.clone();
                    tc["function"]["namespace"] = ns.clone();
                }
                tool_calls.push(tc);
            }
            Some("custom_tool_call") => {
                let mut tc = json!({
                    "id": item["call_id"],
                    "type": "custom",
                    "custom": {
                        "name": item["name"],
                        "input": item["input"],
                    },
                    "function": {
                        "name": item["name"],
                        "arguments": item["input"],
                    }
                });
                if let Some(ns) = item.get("namespace").filter(|v| !v.is_null()) {
                    tc["namespace"] = ns.clone();
                    tc["custom"]["namespace"] = ns.clone();
                    tc["function"]["namespace"] = ns.clone();
                }
                tool_calls.push(tc);
            }
            _ => {}
        }
    }
    if !tool_calls.is_empty() {
        choice["message"]["tool_calls"] = Value::Array(tool_calls);
        if response.status == OutputStatus::Completed {
            choice["finish_reason"] = json!("tool_calls");
        }
    }
    choice
}

pub(super) fn responses_error_event(
    error_type: &str,
    status: Option<StatusCode>,
    message: &str,
    routes: &[crate::inference::RouteFailure],
) -> axum::response::sse::Event {
    let mut error_obj = json!({
        "type": error_type,
        "message": message,
    });
    crate::inference::http::json::name_routes(&mut error_obj, routes);
    let mut payload = json!({
        "type": "error",
        "code": error_type,
        "message": message,
    });
    if let Some(status) = status {
        let code = json!(status.as_u16());
        error_obj["status"] = code.clone();
        payload["status"] = code;
    }
    payload["error"] = error_obj;
    crate::inference::http::sse_json_event("error", &payload).expect("serialize error event")
}

pub(in crate::inference::http) fn abnormal_incomplete(reason: Option<&str>) -> bool {
    !matches!(
        reason,
        Some("max_output_tokens" | "length" | "content_filter")
    )
}

pub(in crate::inference::http) fn incomplete_message(reason: Option<&str>) -> String {
    format!(
        "Upstream response incomplete ({})",
        reason.unwrap_or("missing reason")
    )
}

pub(in crate::inference::http) fn response_failure_message(response: &ResponseObject) -> String {
    if let Some(message) = response
        .error
        .as_ref()
        .map(|e| e.message.trim())
        .filter(|s| !s.is_empty())
    {
        return message.to_owned();
    }
    if response.status == OutputStatus::Incomplete {
        return incomplete_message(
            response
                .incomplete_details
                .as_ref()
                .map(|d| d.reason.as_str()),
        );
    }
    "Response failed".to_owned()
}

pub(in crate::inference::http) fn failed_response(response: &ResponseObject) -> bool {
    response.status == OutputStatus::Failed
        || (response.status == OutputStatus::Incomplete
            && abnormal_incomplete(
                response
                    .incomplete_details
                    .as_ref()
                    .map(|d| d.reason.as_str()),
            ))
}

pub(super) fn failed_event(event: &ResponseEvent) -> bool {
    match event {
        ResponseEvent::Error(_) | ResponseEvent::ResponseFailed(_) => true,
        ResponseEvent::ResponseIncomplete(p) => abnormal_incomplete(
            p.response
                .incomplete_details
                .as_ref()
                .map(|d| d.reason.as_str()),
        ),
        _ => false,
    }
}

pub(super) fn annotate_error(mut payload: &mut Value, routes: &[crate::inference::RouteFailure]) {
    if payload["response"].is_object() {
        payload = &mut payload["response"];
    }
    if payload["error"].is_object() {
        payload = &mut payload["error"];
    }
    crate::inference::http::json::name_routes(payload, routes);
}

pub(super) fn annotate_wire_error(
    data: &str,
    routes: &[crate::inference::RouteFailure],
) -> Option<String> {
    if routes.is_empty() {
        return None;
    }
    let mut payload: Value = serde_json::from_str(data).ok()?;
    annotate_error(&mut payload, routes);
    serde_json::to_string(&payload).ok()
}

pub(crate) fn response_event_payload(event: ResponseEvent) -> Result<Value, serde_json::Error> {
    match event {
        ResponseEvent::ResponseCreated(payload) => add_event_type("response.created", payload),
        ResponseEvent::ResponseInProgress(payload) => {
            add_event_type("response.in_progress", payload)
        }
        ResponseEvent::ResponseCompleted(payload) => add_event_type("response.completed", payload),
        ResponseEvent::ResponseFailed(payload) => add_event_type("response.failed", payload),
        ResponseEvent::ResponseIncomplete(payload) => {
            add_event_type("response.incomplete", payload)
        }
        ResponseEvent::OutputItemAdded(payload) => {
            add_event_type("response.output_item.added", payload)
        }
        ResponseEvent::OutputItemDone(payload) => {
            add_event_type("response.output_item.done", payload)
        }
        ResponseEvent::ContentPartAdded(payload) => {
            add_event_type("response.content_part.added", payload)
        }
        ResponseEvent::ContentPartDone(payload) => {
            add_event_type("response.content_part.done", payload)
        }
        ResponseEvent::OutputTextDelta(payload) => {
            add_event_type("response.output_text.delta", payload)
        }
        ResponseEvent::RefusalDelta(payload) => add_event_type("response.refusal.delta", payload),
        ResponseEvent::RefusalDone(payload) => add_event_type("response.refusal.done", payload),
        ResponseEvent::OutputTextDone(payload) => {
            add_event_type("response.output_text.done", payload)
        }
        ResponseEvent::OutputToken(payload) => add_event_type("response.output_token", payload),
        ResponseEvent::CustomToolCallInputDelta(payload) => {
            add_event_type("response.custom_tool_call_input.delta", payload)
        }
        ResponseEvent::CustomToolCallInputDone(payload) => {
            add_event_type("response.custom_tool_call_input.done", payload)
        }
        ResponseEvent::FunctionCallArgumentsDelta(payload) => {
            add_event_type("response.function_call_arguments.delta", payload)
        }
        ResponseEvent::FunctionCallArgumentsDone(payload) => {
            add_event_type("response.function_call_arguments.done", payload)
        }
        ResponseEvent::ReasoningDelta(payload) => {
            add_event_type("response.reasoning.delta", payload)
        }
        ResponseEvent::ReasoningDone(payload) => add_event_type("response.reasoning.done", payload),
        ResponseEvent::ReasoningSummaryTextDelta(payload) => {
            add_event_type("response.reasoning_summary_text.delta", payload)
        }
        ResponseEvent::ReasoningSummaryTextDone(payload) => {
            add_event_type("response.reasoning_summary_text.done", payload)
        }
        ResponseEvent::Error(payload) => {
            let status = crate::inference::InferenceError::sse_status_from_error_type(
                &payload.error.error_type,
            )
            .and_then(|code| StatusCode::from_u16(code).ok());
            let mut value = add_event_type("error", payload)?;
            if let Some(status) = status {
                let code = json!(status.as_u16());
                if let Some(error_obj) = value.get_mut("error").and_then(Value::as_object_mut) {
                    error_obj.insert("status".to_string(), code.clone());
                }
                if let Some(object) = value.as_object_mut() {
                    object.insert("status".to_string(), code);
                }
            }
            Ok(value)
        }
        ResponseEvent::Done => Ok(json!({ "type": "done" })),
    }
}

fn add_event_type<T: serde::Serialize>(
    event_type: &str,
    payload: T,
) -> Result<Value, serde_json::Error> {
    let mut value = serde_json::to_value(payload)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("type".to_string(), Value::String(event_type.to_string()));
    }
    Ok(value)
}
