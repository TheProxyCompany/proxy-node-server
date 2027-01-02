//! Streaming SSE event translator from internal Responses events to Anthropic Messages SSE.

use crate::inference::anthropic_reasoning;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

pub(super) struct MessagesStream {
    model: String,
    blocks: HashMap<u64, u64>,
    next_index: u64,
    has_tools: bool,
    thinking_blocks: HashSet<u64>,
    buffered_reasoning: HashSet<u64>,
    pending_failed: Option<Value>,
    error_emitted: bool,
}
impl MessagesStream {
    pub(super) fn new(model: String) -> Self {
        Self {
            model,
            blocks: HashMap::new(),
            next_index: 0,
            has_tools: false,
            thinking_blocks: HashSet::new(),
            buffered_reasoning: HashSet::new(),
            pending_failed: None,
            error_emitted: false,
        }
    }
    pub(super) fn clear_pending_failure(&mut self) {
        self.pending_failed = None;
    }
    pub(super) fn start(&self) -> Vec<Value> {
        vec![
            json!({"type":"message_start", "message":{"id":format!("msg_{}",uuid::Uuid::new_v4()),"type":"message","role":"assistant","model":self.model,"content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}}),
        ]
    }
    pub(super) fn push(&mut self, event: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        let output_index = event["output_index"].as_u64().unwrap_or(0);
        match event["type"].as_str().unwrap_or("") {
            "response.output_item.added" => {
                let item = &event["item"];
                let block = match item["type"].as_str() {
                    Some("function_call") => {
                        self.has_tools = true;
                        json!({"type":"tool_use","id":item["call_id"],"name":item["name"],"input":{}})
                    }
                    Some("message") => json!({"type":"text","text":""}),
                    Some("reasoning") if anthropic_reasoning::is_anthropic_model(&self.model) => {
                        let Some(blocks) =
                            item["provider_metadata"]["anthropic"]["thinking"].as_array()
                        else {
                            return out;
                        };
                        if blocks.len() > 1 {
                            self.buffered_reasoning.insert(output_index);
                            return out;
                        }
                        let Some(block) = blocks.first() else {
                            return out;
                        };
                        match block["type"].as_str() {
                            Some("thinking") => {
                                self.thinking_blocks.insert(output_index);
                                json!({"type":"thinking","thinking":"","signature":""})
                            }
                            Some("redacted_thinking") => block.clone(),
                            _ => return out,
                        }
                    }
                    _ => return out,
                };
                let index = self.next_index;
                self.next_index += 1;
                self.blocks.insert(output_index, index);
                out.push(json!({"type":"content_block_start","index":index,"content_block":block}));
            }
            kind @ ("response.output_text.delta"
            | "response.function_call_arguments.delta"
            | "response.reasoning_summary_text.delta") => {
                if let Some(index) = self.blocks.get(&output_index) {
                    let delta = match kind {
                        "response.output_text.delta" => {
                            json!({"type":"text_delta","text":event["delta"]})
                        }
                        "response.function_call_arguments.delta" => {
                            json!({"type":"input_json_delta","partial_json":event["delta"]})
                        }
                        _ => json!({"type":"thinking_delta","thinking":event["delta"]}),
                    };
                    out.push(json!({"type":"content_block_delta","index":index,"delta":delta}));
                }
            }
            "response.output_item.done" => {
                if self.buffered_reasoning.remove(&output_index) {
                    let blocks = anthropic_reasoning::blocks_from_metadata(
                        event["item"].get("provider_metadata"),
                    );
                    for block in blocks {
                        let index = self.next_index;
                        self.next_index += 1;
                        if block["type"] == "thinking" {
                            out.push(json!({"type":"content_block_start","index":index,"content_block":{"type":"thinking","thinking":"","signature":""}}));
                            out.push(json!({"type":"content_block_delta","index":index,"delta":{"type":"thinking_delta","thinking":block["thinking"]}}));
                            out.push(json!({"type":"content_block_delta","index":index,"delta":{"type":"signature_delta","signature":block["signature"]}}));
                        } else {
                            out.push(json!({"type":"content_block_start","index":index,"content_block":block}));
                        }
                        out.push(json!({"type":"content_block_stop","index":index}));
                    }
                    return out;
                }
                if let Some(index) = self.blocks.remove(&output_index) {
                    if self.thinking_blocks.remove(&output_index) {
                        let blocks = anthropic_reasoning::blocks_from_metadata(
                            event["item"].get("provider_metadata"),
                        );
                        let Some(signature) = blocks
                            .first()
                            .and_then(|block| block["signature"].as_str())
                            .filter(|value| !value.is_empty())
                        else {
                            out.push(json!({"type":"error","error":{"type":"api_error","message":"Incomplete signed thinking state"}}));
                            return out;
                        };
                        out.push(json!({"type":"content_block_delta","index":index,"delta":{"type":"signature_delta","signature":signature}}));
                    }
                    out.push(json!({"type":"content_block_stop","index":index}));
                }
            }
            "response.incomplete"
                if super::super::responses::abnormal_incomplete(
                    event
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str),
                ) =>
            {
                if !self.error_emitted {
                    self.pending_failed = None;
                    self.error_emitted = true;
                    let reason = event
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str);
                    let fallback =
                        json!({"message":super::super::responses::incomplete_message(reason)});
                    let error = event
                        .pointer("/response/error")
                        .filter(|value| value.is_object())
                        .unwrap_or(&fallback);
                    out.push(Self::format_error_event(Some(error)));
                }
            }
            "response.completed" | "response.incomplete" => {
                out.push(json!({"type":"message_delta","delta":{"stop_reason":if self.has_tools {"tool_use"} else if event["type"]=="response.incomplete" {"max_tokens"} else {"end_turn"},"stop_sequence":null},"usage":super::message_usage(&event["response"]["usage"])}));
                out.push(json!({"type":"message_stop"}));
            }
            "response.failed" => {
                if !self.error_emitted {
                    self.pending_failed = Some(event.clone());
                }
            }
            "error" => {
                self.pending_failed = None;
                if !self.error_emitted {
                    self.error_emitted = true;
                    let mut error = Self::format_error_event(event.get("error"));
                    if event["usage"]["billed_cost_usd"].is_number() {
                        error["usage"] = super::message_usage(&event["usage"]);
                    }
                    out.push(error);
                }
            }
            "done" => out.extend(self.finish()),
            _ => {}
        }
        out
    }
    pub(super) fn finish(&mut self) -> Vec<Value> {
        let Some(failed) = self.pending_failed.take() else {
            return Vec::new();
        };
        if self.error_emitted {
            return Vec::new();
        }
        self.error_emitted = true;
        vec![Self::format_error_event(failed.pointer("/response/error"))]
    }
    fn format_error_event(err: Option<&Value>) -> Value {
        let raw_type = err
            .and_then(|e| {
                e.get("code")
                    .and_then(crate::inference::error::specific_error_code)
                    .or_else(|| {
                        e.get("type")
                            .and_then(crate::inference::error::specific_error_code)
                    })
            })
            .unwrap_or_else(|| "api_error".to_string());
        let message = err
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Upstream response failed");
        let status = err
            .and_then(|e| e.get("status"))
            .and_then(Value::as_u64)
            .or_else(|| {
                crate::inference::InferenceError::sse_status_from_error_type(&raw_type)
                    .map(u64::from)
            });
        let mut error_obj = json!({"type": raw_type, "message": message});
        if let Some(status) = status {
            error_obj["status"] = json!(status);
        }
        json!({"type": "error", "error": error_obj})
    }
}
