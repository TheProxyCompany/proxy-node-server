//! Pure-serde Open-Responses request and input wire types.

#[path = "input_serde.rs"]
mod input_serde;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

pub const DEFAULT_REASONING_EFFORT: &str = "medium";

pub fn is_hosted_response_item(kind: &str) -> bool {
    matches!(
        kind,
        "web_search_call"
            | "file_search_call"
            | "code_interpreter_call"
            | "mcp_call"
            | "mcp_list_tools"
            | "mcp_approval_request"
            | "mcp_approval_response"
            | "computer_call"
            | "computer_call_output"
            | "image_generation_call"
            | "local_shell_call"
            | "local_shell_call_output"
            | "shell_call"
            | "shell_call_output"
            | "apply_patch_call"
            | "apply_patch_call_output"
            | "item_reference"
            | "compaction"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResponsesInput {
    Text(String),
    Items(Vec<ResponseInputItem>),
}

#[derive(Debug, Clone)]
pub enum ResponseInputItem {
    Message {
        role: String,
        name: Option<String>,
        reasoning_content: Option<String>,
        content: Value,
        tool_calls: Option<Vec<Value>>,
        tool_call_id: Option<String>,
    },
    FunctionCall {
        thought_signature: Option<String>,
        namespace: Option<String>,
        call_id: String,
        name: String,
        arguments: String,
    },
    CustomToolCall {
        namespace: Option<String>,
        call_id: String,
        name: String,
        input: String,
    },
    CustomToolCallOutput {
        call_id: String,
        output: FunctionCallOutputContent,
    },
    FunctionCallOutput {
        call_id: String,
        output: FunctionCallOutputContent,
    },
    Reasoning {
        summary: Option<Vec<Value>>,
        /// The reasoning text, as `{"type": "reasoning_text", "text": ...}` parts.
        content: Option<Vec<Value>>,
        encrypted_content: Option<String>,
        provider_metadata: Option<Value>,
    },
    /// A response's `generation` record, sent back just before the output items of that
    /// response. Asked of the same model again, the turn is replayed as these exact
    /// token ids, so the engine reuses its cache for all of it. Proxy extension.
    Generation {
        model: String,
        tokens: Vec<i32>,
        thinking: bool,
    },
    /// Opaque native OpenAI Responses hosted item preserved verbatim across turns.
    Other(Value),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FunctionCallOutputContent {
    Text(String),
    Content(Vec<Value>),
}

impl FunctionCallOutputContent {
    pub fn to_message_content(&self) -> Value {
        match self {
            Self::Text(text) => Value::String(text.clone()),
            Self::Content(parts) => Value::Array(parts.clone()),
        }
    }
}

impl From<String> for FunctionCallOutputContent {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for FunctionCallOutputContent {
    fn from(value: &str) -> Self {
        Self::Text(value.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReasoningConfig {
    Bool(bool),
    Effort(String),
    Object { effort: String },
}

impl ReasoningConfig {
    pub fn effort(&self) -> Option<String> {
        match self {
            Self::Bool(true) => Some(DEFAULT_REASONING_EFFORT.to_string()),
            Self::Bool(false) => None,
            Self::Effort(effort) => Some(effort.clone()),
            Self::Object { effort } => Some(effort.clone()),
        }
    }

    pub fn explicit_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

impl From<bool> for ReasoningConfig {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<&str> for ReasoningConfig {
    fn from(value: &str) -> Self {
        Self::Effort(value.to_string())
    }
}

impl From<String> for ReasoningConfig {
    fn from(value: String) -> Self {
        Self::Effort(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsesRequest {
    pub input: ResponsesInput,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub top_p: Option<f64>,
    #[serde(default)]
    pub top_k: Option<i32>,
    #[serde(default)]
    pub min_p: Option<f64>,
    #[serde(default)]
    pub deterministic: bool,
    #[serde(default)]
    pub frequency_penalty: Option<f64>,
    #[serde(default)]
    pub presence_penalty: Option<f64>,
    #[serde(default)]
    pub max_output_tokens: Option<i32>,
    #[serde(default)]
    pub top_logprobs: Option<i32>,
    #[serde(default)]
    pub core_tools: Vec<Value>,
    #[serde(default)]
    pub active_tools: Vec<Value>,
    #[serde(default)]
    pub tool_choice: Option<Value>,
    #[serde(default)]
    pub min_tool_calls: Option<i32>,
    #[serde(default)]
    pub max_tool_calls: Option<i32>,
    #[serde(default)]
    pub text: Option<Value>,
    #[serde(default)]
    pub reasoning: Option<ReasoningConfig>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub metadata: Option<HashMap<String, String>>,
    #[serde(default)]
    pub parallel_tool_calls: bool,
    /// None => use the shared prefix cache (default). Some(false) => skip read+write.
    #[serde(default)]
    pub prefix_cache: Option<bool>,
    /// Client-side only: emit one OutputToken event per raw generated token id.
    /// Deliberately never placed on the wire / PromptPayload.
    #[serde(default)]
    pub stream_tokens: bool,
}

impl ResponsesRequest {
    pub fn from_text(text: impl Into<String>) -> Self {
        Self {
            input: ResponsesInput::Text(text.into()),
            stream: false,
            instructions: None,
            temperature: None,
            top_p: None,
            top_k: None,
            min_p: None,
            deterministic: false,
            frequency_penalty: None,
            presence_penalty: None,
            max_output_tokens: None,
            top_logprobs: None,
            core_tools: Vec::new(),
            active_tools: Vec::new(),
            tool_choice: None,
            min_tool_calls: None,
            max_tool_calls: None,
            text: None,
            reasoning: None,
            reasoning_effort: None,
            metadata: None,
            parallel_tool_calls: false,
            prefix_cache: None,
            stream_tokens: false,
        }
    }

    pub fn to_messages(&self) -> Vec<HashMap<String, Value>> {
        match &self.input {
            ResponsesInput::Text(text) => {
                let mut message = HashMap::new();
                message.insert("role".to_string(), Value::String("user".to_string()));
                message.insert("content".to_string(), Value::String(text.clone()));
                vec![message]
            }
            ResponsesInput::Items(items) => {
                // The reasoning, message and function calls of one response are one
                // assistant turn, as they were when the model generated them.
                let mut messages: Vec<HashMap<String, Value>> = Vec::new();
                let mut open_turn = false;
                fn turn<'a>(
                    messages: &'a mut Vec<HashMap<String, Value>>,
                    open_turn: &mut bool,
                ) -> &'a mut HashMap<String, Value> {
                    if !*open_turn {
                        messages.push(HashMap::from([
                            ("role".to_string(), Value::String("assistant".to_string())),
                            ("content".to_string(), Value::String(String::new())),
                        ]));
                        *open_turn = true;
                    }
                    messages.last_mut().expect("just pushed")
                }
                for item in items {
                    match item {
                        ResponseInputItem::Message {
                            role,
                            content,
                            tool_calls,
                            tool_call_id,
                            name,
                            ..
                        } if role != "assistant" => {
                            open_turn = false;
                            let mut message = HashMap::new();
                            message.insert("role".to_string(), Value::String(role.clone()));
                            message.insert("content".to_string(), content.clone());
                            if let Some(calls) = tool_calls {
                                message
                                    .insert("tool_calls".to_string(), Value::Array(calls.clone()));
                            }
                            if let Some(call_id) = tool_call_id {
                                message.insert(
                                    "tool_call_id".to_string(),
                                    Value::String(call_id.clone()),
                                );
                            }
                            if let Some(name) = name {
                                message.insert("name".into(), name.clone().into());
                            }
                            messages.push(message);
                        }
                        ResponseInputItem::Message {
                            content,
                            tool_calls,
                            name,
                            reasoning_content,
                            ..
                        } => {
                            // A second message in a row starts the next turn.
                            if open_turn && messages.last().is_some_and(|m| m["content"] != "") {
                                open_turn = false;
                            }
                            let message = turn(&mut messages, &mut open_turn);
                            for (key, value) in
                                [("name", name), ("reasoning_content", reasoning_content)]
                            {
                                if let Some(value) = value {
                                    message.insert(key.into(), value.clone().into());
                                }
                            }
                            message.insert("content".to_string(), content.clone());
                            if let Some(calls) = tool_calls {
                                message
                                    .insert("tool_calls".to_string(), Value::Array(calls.clone()));
                            }
                        }
                        ResponseInputItem::FunctionCall {
                            namespace,
                            call_id,
                            name,
                            arguments,
                            ..
                        }
                        | ResponseInputItem::CustomToolCall {
                            namespace,
                            call_id,
                            name,
                            input: arguments,
                        } => {
                            let arguments = match item {
                                ResponseInputItem::CustomToolCall { input, .. } => {
                                    serde_json::json!({"input":input}).to_string()
                                }
                                _ => arguments.clone(),
                            };
                            let mut call = serde_json::json!({
                                "id": call_id,
                                "type": "function",
                                "function": {"name": name, "arguments": arguments},
                            });
                            if let ResponseInputItem::FunctionCall {
                                thought_signature: Some(sig),
                                ..
                            } = item
                            {
                                call["extra_content"] =
                                    serde_json::json!({"google":{"thought_signature":sig}});
                            }
                            if let Some(ns) = namespace {
                                call["namespace"] = Value::String(ns.clone());
                            }
                            match turn(&mut messages, &mut open_turn)
                                .entry("tool_calls".to_string())
                                .or_insert_with(|| Value::Array(Vec::new()))
                            {
                                Value::Array(calls) => calls.push(call),
                                other => *other = Value::Array(vec![call]),
                            }
                        }
                        ResponseInputItem::FunctionCallOutput { call_id, output }
                        | ResponseInputItem::CustomToolCallOutput { call_id, output } => {
                            open_turn = false;
                            let mut message = HashMap::new();
                            message.insert("role".to_string(), Value::String("tool".to_string()));
                            message.insert("content".to_string(), output.to_message_content());
                            message
                                .insert("tool_call_id".to_string(), Value::String(call_id.clone()));
                            messages.push(message);
                        }
                        ResponseInputItem::Reasoning {
                            summary,
                            content,
                            provider_metadata,
                            ..
                        } => {
                            // Reasoning opens a model turn: after an answer or a call it
                            // belongs to the next one.
                            let google =
                                crate::inference::cloud::chat_completions::google_extra_content(
                                    provider_metadata.as_ref(),
                                );
                            if google.is_none()
                                && messages.last().is_some_and(|m| {
                                    m["content"] != ""
                                        || m.contains_key("tool_calls")
                                        || m.contains_key("reasoning_content")
                                })
                            {
                                open_turn = false;
                            }

                            let text = content
                                .iter()
                                .chain(summary.iter())
                                .flatten()
                                .filter_map(|part| part.get("text").and_then(Value::as_str))
                                .collect::<Vec<_>>()
                                .join("\n");
                            if let Some(extra) = google {
                                turn(&mut messages, &mut open_turn)
                                    .insert("extra_content".into(), extra);
                            }
                            if !text.is_empty() {
                                turn(&mut messages, &mut open_turn)
                                    .insert("reasoning_content".to_string(), Value::String(text));
                            }
                        }
                        ResponseInputItem::Generation {
                            model,
                            tokens,
                            thinking,
                        } => {
                            open_turn = false;
                            turn(&mut messages, &mut open_turn).insert(
                                "generation".to_string(),
                                serde_json::json!({"model": model, "tokens": tokens, "thinking": thinking}),
                            );
                        }
                        ResponseInputItem::Other(_) => {}
                    }
                }
                messages
            }
        }
    }
}
