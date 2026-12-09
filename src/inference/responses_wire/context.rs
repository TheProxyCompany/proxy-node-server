//! Wire-fidelity context for `/inference/v1/responses` across native and translated routes.

use serde_json::{Map, Value, json};
use std::collections::HashMap;

use super::rewrite::{custom_wire_item_id, extract_custom_tool_input};
use crate::inference::InferenceError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ResponsesToolKind {
    Function,
    Custom,
}

impl ResponsesToolKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Custom => "custom",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResponsesToolIdentity {
    pub kind: ResponsesToolKind,
    pub namespace: Option<String>,
    pub original_name: String,
    pub provider_name: String,
    pub strict: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ResponsesToolRegistry {
    entries: Vec<ResponsesToolIdentity>,
    by_provider: HashMap<String, usize>,
    next_suffix: HashMap<String, usize>,
    by_scoped: HashMap<(ResponsesToolKind, Option<String>, String), usize>,
    by_unscoped: HashMap<(ResponsesToolKind, String), Option<usize>>,
}

impl ResponsesToolRegistry {
    pub(crate) fn entries(&self) -> &[ResponsesToolIdentity] {
        &self.entries
    }

    pub(crate) fn register(
        &mut self,
        kind: ResponsesToolKind,
        namespace: Option<&str>,
        original_name: &str,
        strict: Option<bool>,
    ) -> &ResponsesToolIdentity {
        let provider_name = unique_provider_name(
            namespace,
            original_name,
            &self.by_provider,
            &mut self.next_suffix,
        );
        let idx = self.entries.len();
        let ns_owned = namespace.map(str::to_string);
        let name_owned = original_name.to_string();
        self.by_provider.insert(provider_name.clone(), idx);
        self.by_scoped
            .insert((kind, ns_owned.clone(), name_owned.clone()), idx);
        self.by_unscoped
            .entry((kind, name_owned.clone()))
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
        self.entries.push(ResponsesToolIdentity {
            kind,
            namespace: ns_owned,
            original_name: name_owned,
            provider_name,
            strict,
        });
        &self.entries[idx]
    }

    pub(crate) fn by_provider_name(&self, provider_name: &str) -> Option<&ResponsesToolIdentity> {
        self.by_provider
            .get(provider_name)
            .map(|&idx| &self.entries[idx])
    }

    pub(crate) fn strict_for_provider_name(&self, provider_name: &str) -> Option<bool> {
        self.by_provider_name(provider_name)
            .and_then(|entry| entry.strict)
    }

    pub(crate) fn resolve_history_call(
        &mut self,
        kind: ResponsesToolKind,
        namespace: Option<&str>,
        original_name: &str,
    ) -> String {
        let scoped_key = (
            kind,
            namespace.map(str::to_string),
            original_name.to_string(),
        );
        if let Some(&idx) = self.by_scoped.get(&scoped_key) {
            return self.entries[idx].provider_name.clone();
        }
        if namespace.is_none() {
            if let Some(Some(idx)) = self.by_unscoped.get(&(kind, scoped_key.2)) {
                return self.entries[*idx].provider_name.clone();
            }
        }
        self.register(kind, namespace, original_name, None)
            .provider_name
            .clone()
    }

    pub(crate) fn rewrite_output_item_json(&self, item: &mut Value) {
        if item["type"].as_str() != Some("function_call") {
            return;
        }
        let Some(provider_name) = item["name"].as_str() else {
            return;
        };
        let Some(identity) = self.by_provider_name(provider_name) else {
            return;
        };
        match identity.kind {
            ResponsesToolKind::Function => {
                item["name"] = json!(identity.original_name);
                if let Some(ns) = &identity.namespace {
                    item["namespace"] = json!(ns);
                }
            }
            ResponsesToolKind::Custom => {
                let raw_args = item["arguments"].as_str().unwrap_or_default();
                let completed = item["status"].as_str() == Some("completed");
                let input_str = if completed {
                    extract_custom_tool_input(raw_args)
                } else {
                    String::new()
                };
                let raw_id = item["id"].as_str().unwrap_or_default();
                let wire_id = custom_wire_item_id(raw_id);
                let mut custom = json!({
                    "type": "custom_tool_call",
                    "id": wire_id,
                    "call_id": item["call_id"],
                    "name": identity.original_name,
                    "input": input_str,
                    "status": item["status"],
                });
                if let Some(ns) = &identity.namespace {
                    custom["namespace"] = json!(ns);
                }
                *item = custom;
            }
        }
    }

    pub(crate) fn rewrite_response_output_array(&self, output: &mut Value) {
        if let Some(items) = output.as_array_mut() {
            for item in items {
                self.rewrite_output_item_json(item);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WireMediaSlot {
    pub item_index: usize,
    pub field: &'static str,
    pub part_index: usize,
    pub text_type: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct NativeResponses {
    pub fields: Map<String, Value>,
    pub input: Option<Vec<Value>>,
    pub(crate) media_slots: HashMap<(usize, usize), WireMediaSlot>,
    pub(crate) tool_registry: ResponsesToolRegistry,
    pub unrepresentable_on_translated: Option<String>,
}

impl NativeResponses {
    pub fn clear_media_slots(&mut self) {
        self.media_slots.clear();
    }
    pub fn apply_caption(&mut self, message_index: usize, block_index: usize, caption: &str) {
        let Some(items) = self.input.as_mut() else {
            return;
        };
        if let Some(slot) = self.media_slots.remove(&(message_index, block_index)) {
            if let Some(part) = items
                .get_mut(slot.item_index)
                .and_then(|item| item.get_mut(slot.field))
                .and_then(Value::as_array_mut)
                .and_then(|parts| parts.get_mut(slot.part_index))
            {
                *part = json!({
                    "type": slot.text_type,
                    "text": caption,
                });
            }
        }
    }

    pub(crate) fn validate_translated_route(&self) -> Result<(), InferenceError> {
        if let Some(reason) = &self.unrepresentable_on_translated {
            return Err(InferenceError::InvalidRequest(reason.clone()));
        }
        Ok(())
    }

    pub(crate) fn merge_into_body(&self, body: &mut Map<String, Value>) {
        if let Some(input) = &self.input {
            body.insert("input".to_string(), Value::Array(input.clone()));
        }
        for (key, value) in &self.fields {
            if matches!(key.as_str(), "input" | "stream") {
                continue;
            }
            if key == "reasoning" {
                let Some(mut obj) = value.as_object().cloned() else {
                    continue;
                };
                if let Some(effort) = obj
                    .get("effort")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                {
                    if effort.is_empty() || effort == "adaptive" {
                        obj.remove("effort");
                    } else if effort == "max" {
                        obj.insert("effort".to_string(), json!("xhigh"));
                    } else {
                        obj.insert("effort".to_string(), json!(effort));
                    }
                }
                if obj.is_empty() {
                    body.remove("reasoning");
                } else {
                    body.insert("reasoning".to_string(), Value::Object(obj));
                }
                continue;
            }
            body.insert(key.clone(), value.clone());
        }
    }
}

fn sanitize_provider_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "_tool".to_string()
    } else {
        out
    }
}

fn unique_provider_name(
    namespace: Option<&str>,
    original_name: &str,
    used: &HashMap<String, usize>,
    next_suffix: &mut HashMap<String, usize>,
) -> String {
    let mut base = match namespace {
        Some(ns) => format!(
            "{}__{}",
            sanitize_provider_ident(ns),
            sanitize_provider_ident(original_name)
        ),
        None => sanitize_provider_ident(original_name),
    };
    if base.len() > 56 {
        base.truncate(56);
    }
    if !used.contains_key(&base) {
        return base;
    }
    let idx = next_suffix.entry(base.clone()).or_insert(2);
    loop {
        let candidate = format!("{base}_{idx}");
        *idx += 1;
        if !used.contains_key(&candidate) {
            return candidate;
        }
    }
}
