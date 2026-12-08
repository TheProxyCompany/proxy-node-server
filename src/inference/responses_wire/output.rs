use super::input::ResponseInputItem;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum OutputStatus {
    #[default]
    Completed,
    Incomplete,
    InProgress,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputTextContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
    #[serde(default)]
    pub annotations: Vec<Value>,
    #[serde(default)]
    pub logprobs: Vec<Value>,
}

impl OutputTextContent {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            content_type: "output_text".to_string(),
            text: text.into(),
            annotations: Vec::new(),
            logprobs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReasoningContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

impl ReasoningContent {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            content_type: "reasoning_text".to_string(),
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReasoningSummaryTextContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputMessage {
    pub id: String,
    pub status: OutputStatus,
    pub role: String,
    pub content: Vec<OutputTextContent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputFunctionCall {
    pub id: String,
    pub call_id: String,
    pub name: String,
    pub arguments: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub status: OutputStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputCustomToolCall {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub call_id: String,
    pub name: String,
    pub input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<OutputStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputReasoning {
    pub id: String,
    #[serde(default)]
    pub status: OutputStatus,
    #[serde(default)]
    pub summary: Vec<ReasoningSummaryTextContent>,
    #[serde(default)]
    pub content: Vec<ReasoningContent>,
    #[serde(default)]
    pub encrypted_content: Option<String>,
    /// Provider-scoped replay state (for example, signed Anthropic thinking).
    /// This is distinct from OpenAI encrypted reasoning content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_metadata: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseOutputItem {
    Message(OutputMessage),
    FunctionCall(OutputFunctionCall),
    CustomToolCall(OutputCustomToolCall),
    Reasoning(OutputReasoning),
}

/// The input items that carry a finished response into the next request: its
/// `generation` record first, then its output items. Sent back to the same model the
/// turn is replayed id for id; any other model reads the reasoning, text and calls.
pub fn response_input_items(
    output: &[ResponseOutputItem],
    generation: Option<&Value>,
) -> Vec<ResponseInputItem> {
    let record = generation.and_then(|record| {
        Some(ResponseInputItem::Generation {
            model: record.get("model")?.as_str()?.to_string(),
            tokens: serde_json::from_value(record.get("tokens")?.clone()).ok()?,
            thinking: record
                .get("thinking")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    });
    let items = output.iter().map(|item| match item {
        ResponseOutputItem::Message(message) => ResponseInputItem::Message {
            role: message.role.clone(),
            name: None,
            reasoning_content: None,
            content: Value::String(
                message
                    .content
                    .iter()
                    .map(|part| part.text.as_str())
                    .collect(),
            ),
            tool_calls: None,
            tool_call_id: None,
        },
        ResponseOutputItem::FunctionCall(call) => ResponseInputItem::FunctionCall {
            call_id: call.call_id.clone(),
            name: call.name.clone(),
            arguments: call.arguments.clone(),
        },
        ResponseOutputItem::CustomToolCall(call) => ResponseInputItem::CustomToolCall {
            call_id: call.call_id.clone(),
            name: call.name.clone(),
            input: call.input.clone(),
        },
        ResponseOutputItem::Reasoning(reasoning) => ResponseInputItem::Reasoning {
            summary: None,
            content: Some(
                reasoning
                    .content
                    .iter()
                    .map(|part| serde_json::json!({"type": "reasoning_text", "text": part.text}))
                    .collect(),
            ),
            encrypted_content: reasoning.encrypted_content.clone(),
            provider_metadata: reasoning.provider_metadata.clone(),
        },
    });
    record.into_iter().chain(items).collect()
}

impl ResponseOutputItem {
    pub fn item_type(&self) -> &'static str {
        match self {
            Self::Message(_) => "message",
            Self::CustomToolCall(_) => "custom_tool_call",
            Self::FunctionCall(_) => "function_call",
            Self::Reasoning(_) => "reasoning",
        }
    }
}
