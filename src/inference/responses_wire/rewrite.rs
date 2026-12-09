use super::context::*;
use serde_json::{Value, json};
use std::collections::HashMap;
struct ActiveStreamTool {
    identity: ResponsesToolIdentity,
    wire_item_id: String,
    decoder: InputDelta,
    emitted_prefix: String,
}

#[derive(Default)]
pub(crate) struct TranslatedStreamRewriter {
    registry: ResponsesToolRegistry,
    next_seq: u64,
    active_tools: HashMap<String, ActiveStreamTool>,
}

impl TranslatedStreamRewriter {
    pub(crate) fn new(registry: ResponsesToolRegistry) -> Self {
        Self {
            registry,
            next_seq: 0,
            active_tools: HashMap::new(),
        }
    }

    fn stamp(&mut self, mut payload: Value) -> Value {
        if let Some(obj) = payload.as_object_mut() {
            if obj.contains_key("sequence_number") {
                obj.insert("sequence_number".to_string(), json!(self.next_seq));
                self.next_seq += 1;
            }
        }
        payload
    }

    pub(crate) fn transform(
        &mut self,
        event_name: String,
        mut payload: Value,
    ) -> Vec<(String, Value)> {
        match event_name.as_str() {
            "response.output_item.added" => {
                if payload["item"]["type"].as_str() == Some("function_call") {
                    if let (Some(orig_item_id), Some(provider_name)) = (
                        payload["item"]["id"].as_str().map(str::to_string),
                        payload["item"]["name"].as_str(),
                    ) {
                        if let Some(identity) =
                            self.registry.by_provider_name(provider_name).cloned()
                        {
                            let wire_item_id = if identity.kind == ResponsesToolKind::Custom {
                                custom_wire_item_id(&orig_item_id)
                            } else {
                                orig_item_id.clone()
                            };
                            self.active_tools.insert(
                                orig_item_id,
                                ActiveStreamTool {
                                    identity,
                                    wire_item_id,
                                    decoder: InputDelta::default(),
                                    emitted_prefix: String::new(),
                                },
                            );
                        }
                    }
                    self.registry.rewrite_output_item_json(&mut payload["item"]);
                }
                vec![(event_name, self.stamp(payload))]
            }
            "response.function_call_arguments.delta" => {
                let item_id = payload["item_id"].as_str().unwrap_or_default().to_string();
                let delta = payload["delta"].as_str().unwrap_or_default().to_string();
                let output_index = payload["output_index"].as_u64().unwrap_or(0);
                if let Some(active) = self.active_tools.get_mut(&item_id) {
                    if active.identity.kind == ResponsesToolKind::Custom {
                        let chunk = active.decoder.push(&delta);
                        if !chunk.is_empty() {
                            active.emitted_prefix.push_str(&chunk);
                            let wire_id = active.wire_item_id.clone();
                            let ev = self.stamp(json!({
                                "type": "response.custom_tool_call_input.delta",
                                "sequence_number": 0,
                                "output_index": output_index,
                                "item_id": wire_id,
                                "delta": chunk,
                            }));
                            return vec![("response.custom_tool_call_input.delta".to_string(), ev)];
                        }
                        return Vec::new();
                    }
                }
                vec![(event_name, self.stamp(payload))]
            }
            "response.function_call_arguments.done" => {
                let item_id = payload["item_id"].as_str().unwrap_or_default().to_string();
                let raw_args = payload["arguments"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let output_index = payload["output_index"].as_u64().unwrap_or(0);
                if let Some(active) = self.active_tools.get_mut(&item_id) {
                    if active.identity.kind == ResponsesToolKind::Custom {
                        let full_input = extract_custom_tool_input(&raw_args);
                        let wire_id = active.wire_item_id.clone();
                        let tail_owned = full_input
                            .strip_prefix(&active.emitted_prefix)
                            .unwrap_or("")
                            .to_string();
                        active.emitted_prefix = full_input.clone();
                        let mut out = Vec::new();
                        if !tail_owned.is_empty() {
                            let delta_ev = self.stamp(json!({
                                "type": "response.custom_tool_call_input.delta",
                                "sequence_number": 0,
                                "output_index": output_index,
                                "item_id": wire_id,
                                "delta": tail_owned,
                            }));
                            out.push((
                                "response.custom_tool_call_input.delta".to_string(),
                                delta_ev,
                            ));
                        }
                        let done_ev = self.stamp(json!({
                            "type": "response.custom_tool_call_input.done",
                            "sequence_number": 0,
                            "output_index": output_index,
                            "item_id": wire_id,
                            "input": full_input,
                        }));
                        out.push(("response.custom_tool_call_input.done".to_string(), done_ev));
                        return out;
                    }
                    payload["name"] = json!(active.identity.original_name);
                    if let Some(ns) = &active.identity.namespace {
                        payload["namespace"] = json!(ns);
                    }
                }
                vec![(event_name, self.stamp(payload))]
            }
            "response.output_item.done" => {
                self.registry.rewrite_output_item_json(&mut payload["item"]);
                vec![(event_name, self.stamp(payload))]
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                self.registry
                    .rewrite_response_output_array(&mut payload["response"]["output"]);
                vec![(event_name, self.stamp(payload))]
            }
            _ => vec![(event_name, self.stamp(payload))],
        }
    }
}

pub(super) fn custom_wire_item_id(raw_id: &str) -> String {
    match raw_id.strip_prefix("fc_") {
        Some(rest) => format!("ct_{rest}"),
        None => raw_id.to_string(),
    }
}

pub(crate) fn extract_custom_tool_input(raw_arguments: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(raw_arguments) {
        match val {
            Value::Object(mut map) => {
                if let Some(Value::String(s)) = map.remove("input") {
                    return s;
                }
            }
            Value::String(s) => return s,
            _ => {}
        }
    }
    raw_arguments.to_string()
}

// The translated custom schema has one string field: {"input":"..."}.
// Defer noncanonical envelopes to the complete JSON supplied in the done event.
#[derive(Default)]
struct InputDelta {
    prefix: usize,
    escape: String,
    finished: bool,
}

impl InputDelta {
    fn push(&mut self, delta: &str) -> String {
        const PREFIX: &[u8] = br#"{"input":""#;
        let mut out = String::new();
        for ch in delta.chars() {
            if self.finished {
                break;
            }
            if self.prefix < PREFIX.len() {
                if ch == char::from(PREFIX[self.prefix]) {
                    self.prefix += 1;
                } else if !(matches!(self.prefix, 0 | 1 | 8 | 9) && ch.is_ascii_whitespace()) {
                    self.finished = true;
                }
                continue;
            }
            if !self.escape.is_empty() {
                self.escape.push(ch);
                let len = self.escape.len();
                if self.escape.starts_with("\\u")
                    && (len < 6
                        || (len < 12
                            && u16::from_str_radix(self.escape.get(2..6).unwrap_or(""), 16)
                                .is_ok_and(|n| (0xd800..=0xdbff).contains(&n))))
                {
                    continue;
                }
                match serde_json::from_str::<String>(&format!("\"{}\"", self.escape)) {
                    Ok(decoded) => out.push_str(&decoded),
                    Err(_) => self.finished = true,
                }
                self.escape.clear();
            } else {
                match ch {
                    '\\' => self.escape.push(ch),
                    '"' => self.finished = true,
                    _ => out.push(ch),
                }
            }
        }
        out
    }
}
