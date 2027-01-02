#![allow(unused_imports)]
use super::*;

pub(crate) fn build_generate_content_response(
    model_version: &str,
    response: &ResponseObject,
) -> Value {
    let parts = parts_from_output_items(&response.output);
    let finish_reason = if response.status == OutputStatus::Incomplete {
        "MAX_TOKENS"
    } else {
        "STOP"
    };
    let mut out = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": parts,
            },
            "finishReason": finish_reason,
            "index": 0,
        }],
        "modelVersion": model_version,
        "responseId": response.id,
    });
    if let Some(usage) = response.usage.as_ref() {
        out["usageMetadata"] = usage_metadata_value(usage);
    }
    out
}

pub(crate) fn parts_from_output_items(items: &[ResponseOutputItem]) -> Vec<Value> {
    let mut parts = Vec::new();
    for item in items {
        match item {
            ResponseOutputItem::Reasoning(reasoning) => {
                let text = reasoning
                    .summary
                    .iter()
                    .map(|s| s.text.as_str())
                    .collect::<Vec<_>>()
                    .join("");
                let sig = extract_signature(reasoning.provider_metadata.as_ref());
                if !text.is_empty() || sig.is_some() {
                    let mut p = json!({
                        "thought": true,
                        "text": text,
                    });
                    if let Some(s) = sig {
                        p["thoughtSignature"] = json!(s);
                    }
                    parts.push(p);
                }
            }
            ResponseOutputItem::CustomToolCall(call) => {
                parts.push(json!({"functionCall":{"name":call.name,"args":{"input":call.input}}}))
            }
            ResponseOutputItem::Message(msg) => {
                for block in &msg.content {
                    if let Some(text) = block
                        .as_text()
                        .or_else(|| block.as_refusal())
                        .filter(|s| !s.is_empty())
                    {
                        parts.push(json!({ "text": text }));
                    }
                }
            }
            ResponseOutputItem::FunctionCall(fc) => {
                parts.push(function_call_part(
                    &fc.name,
                    &fc.arguments,
                    fc.metadata.as_ref(),
                ));
            }
            ResponseOutputItem::Other(_) => {}
        }
    }
    parts
}

pub(crate) fn function_call_part(name: &str, arguments: &str, metadata: Option<&Value>) -> Value {
    let args = serde_json::from_str::<Value>(arguments)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let mut fc_obj = json!({
        "name": name,
        "args": args,
    });
    if let Some(id) = extract_explicit_id(metadata) {
        fc_obj["id"] = json!(id);
    }
    let mut part = json!({ "functionCall": fc_obj });
    if let Some(sig) = extract_signature(metadata) {
        part["thoughtSignature"] = json!(sig);
    }
    part
}

pub(crate) fn extract_explicit_id(metadata: Option<&Value>) -> Option<&str> {
    metadata?
        .get("geminiExplicitId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

pub(crate) fn extract_signature(metadata: Option<&Value>) -> Option<&str> {
    let m = metadata?;
    m.get("thoughtSignature")
        .or_else(|| m.get("thought_signature"))
        .or_else(|| m.get("google").and_then(|g| g.get("thought_signature")))
        .or_else(|| m.get("google").and_then(|g| g.get("thoughtSignature")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

pub(crate) fn usage_metadata_value(usage: &ResponseUsage) -> Value {
    let mut meta = json!({
        "promptTokenCount": usage.input_tokens,
        "candidatesTokenCount": usage.output_tokens,
        "totalTokenCount": usage.total_tokens,
    });
    if let Some(details) = usage.input_tokens_details.as_ref()
        && details.cached_tokens > 0
    {
        meta["cachedContentTokenCount"] = json!(details.cached_tokens);
    }
    if let Some(details) = usage.output_tokens_details.as_ref()
        && details.reasoning_tokens > 0
    {
        meta["thoughtsTokenCount"] = json!(details.reasoning_tokens);
    }
    if let (Some(id), Some(cost)) = (&usage.request_id, usage.billed_cost_usd) {
        meta["request_id"] = json!(id);
        meta["billed_cost_usd"] = json!(cost);
    }
    meta
}

pub(crate) fn record_event_seat_usage(seat: &SeatStream, event: &ResponseEvent) {
    match event {
        ResponseEvent::ResponseCompleted(p) => {
            if let Some(u) = p.response.usage.as_ref() {
                seat.record_usage(u);
            }
        }
        ResponseEvent::ResponseIncomplete(p) => {
            if let Some(u) = p.response.usage.as_ref() {
                seat.record_usage(u);
            }
        }
        ResponseEvent::ResponseFailed(p) => {
            if let Some(u) = p.response.usage.as_ref() {
                seat.record_usage(u);
            }
        }
        ResponseEvent::Error(p) => {
            if let Some(usage) = &p.usage {
                seat.record_usage(usage);
            }
            seat.record_error(&p.error.message);
        }
        _ => {}
    }
}

pub(crate) enum GeminiStreamState {
    Open,
    FailedPending(String),
    Terminal,
}

pub(crate) struct GeminiStreamAdapter {
    pub(crate) model_version: String,
    pub(crate) streamed_reasoning_items: HashSet<String>,
    pub(crate) emitted_any_parts: bool,
    pub(crate) state: GeminiStreamState,
}

impl GeminiStreamAdapter {
    pub(crate) fn new(model_version: String) -> Self {
        Self {
            model_version,
            streamed_reasoning_items: HashSet::new(),
            emitted_any_parts: false,
            state: GeminiStreamState::Open,
        }
    }

    pub(crate) fn mark_terminal(&mut self) {
        self.state = GeminiStreamState::Terminal;
    }

    pub(crate) fn finish(&mut self) -> Vec<Value> {
        let prev = std::mem::replace(&mut self.state, GeminiStreamState::Terminal);
        match prev {
            GeminiStreamState::Terminal => Vec::new(),
            GeminiStreamState::FailedPending(message) => {
                vec![gemini_error_payload(502, "UNAVAILABLE", message)]
            }
            GeminiStreamState::Open => vec![gemini_error_payload(
                502,
                "UNAVAILABLE",
                "Upstream inference stream ended before completion",
            )],
        }
    }

    pub(crate) fn candidate_chunk(
        &self,
        parts: Vec<Value>,
        snapshot: Option<(&ResponseSnapshot, &str)>,
    ) -> Value {
        let mut candidate = json!({
            "content": {
                "role": "model",
                "parts": parts,
            },
            "index": 0,
        });
        let mut chunk = json!({
            "modelVersion": self.model_version,
        });
        if let Some((snap, finish_reason)) = snapshot {
            candidate["finishReason"] = json!(finish_reason);
            chunk["responseId"] = json!(snap.id);
            if let Some(usage) = snap.usage.as_ref() {
                chunk["usageMetadata"] = usage_metadata_value(usage);
            }
        }
        chunk["candidates"] = json!([candidate]);
        chunk
    }

    pub(crate) fn push(&mut self, event: ResponseEvent) -> Vec<Value> {
        match event {
            ResponseEvent::ReasoningSummaryTextDelta(ev) => {
                if ev.delta.is_empty() {
                    return Vec::new();
                }
                self.streamed_reasoning_items.insert(ev.item_id);
                self.emitted_any_parts = true;
                vec![self.candidate_chunk(vec![json!({ "thought": true, "text": ev.delta })], None)]
            }
            ResponseEvent::OutputTextDelta(ev) => {
                if ev.delta.is_empty() {
                    return Vec::new();
                }
                self.emitted_any_parts = true;
                vec![self.candidate_chunk(vec![json!({ "text": ev.delta })], None)]
            }
            ResponseEvent::OutputItemDone(ev) => {
                match ev.item {
                    ResponseOutputItem::Reasoning(reasoning) => {
                        let already_streamed =
                            self.streamed_reasoning_items.contains(&reasoning.id);
                        let sig = extract_signature(reasoning.provider_metadata.as_ref());
                        let summary_text = if already_streamed {
                            String::new()
                        } else {
                            reasoning
                                .summary
                                .iter()
                                .map(|s| s.text.as_str())
                                .collect::<Vec<_>>()
                                .join("")
                        };
                        if summary_text.is_empty() && sig.is_none() {
                            return Vec::new();
                        }
                        let mut part = json!({
                            "thought": true,
                            "text": summary_text,
                        });
                        if let Some(s) = sig {
                            part["thoughtSignature"] = json!(s);
                        }
                        self.emitted_any_parts = true;
                        vec![self.candidate_chunk(vec![part], None)]
                    }
                    ResponseOutputItem::FunctionCall(fc) => {
                        self.emitted_any_parts = true;
                        let part =
                            function_call_part(&fc.name, &fc.arguments, fc.metadata.as_ref());
                        vec![self.candidate_chunk(vec![part], None)]
                    }
                    ResponseOutputItem::CustomToolCall(call) => {
                        self.emitted_any_parts = true;
                        vec![self.candidate_chunk(vec![json!({"functionCall":{"name":call.name,"args":{"input":call.input}}})],None)]
                    }
                    ResponseOutputItem::Message(_) | ResponseOutputItem::Other(_) => Vec::new(),
                }
            }
            ResponseEvent::ResponseCompleted(ev) => {
                self.state = GeminiStreamState::Terminal;
                let tail_parts = if self.emitted_any_parts {
                    Vec::new()
                } else {
                    parts_from_output_items(&ev.response.output)
                };
                self.emitted_any_parts = true;
                vec![self.candidate_chunk(tail_parts, Some((&ev.response, "STOP")))]
            }
            ResponseEvent::ResponseIncomplete(ev) => {
                if matches!(self.state, GeminiStreamState::Terminal) {
                    return Vec::new();
                }
                let reason = ev
                    .response
                    .incomplete_details
                    .as_ref()
                    .map(|d| d.reason.as_str());
                if crate::inference::http::responses::abnormal_incomplete(reason) {
                    self.state = GeminiStreamState::Terminal;
                    return vec![gemini_error_payload(
                        502,
                        "UNAVAILABLE",
                        crate::inference::http::responses::incomplete_message(reason),
                    )];
                }
                self.state = GeminiStreamState::Terminal;
                let tail_parts = if self.emitted_any_parts {
                    Vec::new()
                } else {
                    parts_from_output_items(&ev.response.output)
                };
                self.emitted_any_parts = true;
                vec![self.candidate_chunk(tail_parts, Some((&ev.response, "MAX_TOKENS")))]
            }
            ResponseEvent::ResponseFailed(_) => {
                if matches!(self.state, GeminiStreamState::Open) {
                    self.state = GeminiStreamState::FailedPending(
                        "Model inference failed without an error detail.".to_string(),
                    );
                }
                Vec::new()
            }
            ResponseEvent::Error(ev) => {
                if matches!(self.state, GeminiStreamState::Terminal) {
                    return Vec::new();
                }
                self.state = GeminiStreamState::Terminal;
                let mut error = gemini_error_payload(502, "UNAVAILABLE", &ev.error.message);
                if let Some(usage) = &ev.usage {
                    error["usageMetadata"] = usage_metadata_value(usage);
                }
                vec![error]
            }
            _ => Vec::new(),
        }
    }
}

pub(crate) fn gemini_code_and_status_for_backend(
    error: &BackendError,
) -> (StatusCode, &'static str) {
    match error {
        BackendError::InvalidModel(_) | BackendError::InvalidRequest(_) => {
            (StatusCode::BAD_REQUEST, "INVALID_ARGUMENT")
        }
        BackendError::ModelFailed(_) => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE"),
        BackendError::BackendUnavailable(_) => (StatusCode::BAD_GATEWAY, "UNAVAILABLE"),
        BackendError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL"),
        BackendError::Status(status, _) => (*status, grpc_status_for_http(*status)),
        BackendError::GatewayBlocked(_) => (StatusCode::FORBIDDEN, "PERMISSION_DENIED"),
        BackendError::Routed(error, _) => gemini_code_and_status_for_backend(error),
    }
}

pub(crate) fn grpc_status_for_http(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 | 422 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        402 | 429 => "RESOURCE_EXHAUSTED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "ABORTED",
        413 => "OUT_OF_RANGE",
        503 => "UNAVAILABLE",
        504 => "DEADLINE_EXCEEDED",
        s if s >= 500 => "INTERNAL",
        _ => "INTERNAL",
    }
}

pub(crate) fn gemini_error_payload(code: u16, status: &str, message: impl AsRef<str>) -> Value {
    json!({
        "error": {
            "code": code,
            "message": message.as_ref(),
            "status": status,
        }
    })
}

pub(crate) fn gemini_error_response(
    http_status: StatusCode,
    grpc_status: &str,
    message: impl AsRef<str>,
) -> Response {
    (
        http_status,
        Json(gemini_error_payload(
            http_status.as_u16(),
            grpc_status,
            message,
        )),
    )
        .into_response()
}

pub(crate) fn annotate_gemini_routes(
    payload: &mut Value,
    routes: &[crate::inference::RouteFailure],
) {
    let Some(error) = payload.get_mut("error") else {
        return;
    };
    let numeric_code = error.get("code").filter(|v| v.is_number()).cloned();
    crate::inference::http::json::name_routes(error, routes);
    if let Some(num) = numeric_code {
        error["code"] = num;
    }
}

pub(crate) fn map_gemini_backend_error(error: BackendError) -> Response {
    let message = error.to_string();
    let (http_status, grpc_status) = gemini_code_and_status_for_backend(&error);
    let mut payload = gemini_error_payload(http_status.as_u16(), grpc_status, message);
    annotate_gemini_routes(&mut payload, error.routes());
    (http_status, Json(payload)).into_response()
}
