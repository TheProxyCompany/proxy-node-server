use super::input::ResponseInputItem;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) fn deserialize_null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(d).map(Option::unwrap_or_default)
}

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
    pub text: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub annotations: Vec<Value>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub logprobs: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseContentPart {
    OutputText(OutputTextContent),
    Refusal {
        refusal: String,
    },
    #[serde(untagged)]
    Reasoning(ReasoningContent),
    #[serde(untagged)]
    Other(Value),
}

impl<'de> Deserialize<'de> for ResponseContentPart {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = Value::deserialize(deserializer)?;
        match value
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::missing_field("type"))?
        {
            "output_text" => serde_json::from_value(value)
                .map(Self::OutputText)
                .map_err(Error::custom),
            "reasoning_text" => serde_json::from_value(value)
                .map(Self::Reasoning)
                .map_err(Error::custom),
            "refusal" => Ok(Self::Refusal {
                refusal: value["refusal"]
                    .as_str()
                    .ok_or_else(|| Error::missing_field("refusal"))?
                    .to_owned(),
            }),
            _ => Ok(Self::Other(value)),
        }
    }
}

impl ResponseContentPart {
    pub fn output_text(text: impl Into<String>) -> Self {
        Self::OutputText(OutputTextContent {
            text: text.into(),
            annotations: Vec::new(),
            logprobs: Vec::new(),
        })
    }
    pub fn as_text(&self) -> Option<&str> {
        if let Self::OutputText(part) = self {
            Some(&part.text)
        } else {
            None
        }
    }
    pub fn as_refusal(&self) -> Option<&str> {
        if let Self::Refusal { refusal } = self {
            Some(refusal)
        } else {
            None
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub content: Vec<ResponseContentPart>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputFunctionCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub call_id: String,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub arguments: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<OutputStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputCustomToolCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub call_id: String,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub input: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<OutputStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputReasoning {
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status: OutputStatus,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub summary: Vec<ReasoningSummaryTextContent>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub content: Vec<ReasoningContent>,
    #[serde(default)]
    pub encrypted_content: Option<String>,
    /// Provider-scoped replay state (for example, signed Anthropic thinking).
    /// This is distinct from OpenAI encrypted reasoning content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_metadata: Option<Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResponseOutputItem {
    Message(OutputMessage),
    FunctionCall(OutputFunctionCall),
    CustomToolCall(OutputCustomToolCall),
    Reasoning(OutputReasoning),
    /// Any hosted or provider-specific Responses output item (for example
    /// `web_search_call`, `file_search_call`, `code_interpreter_call`, `mcp_call`)
    /// preserved verbatim so terminal snapshots never drop unknown `"type"` tags.
    Other(Value),
}

impl Serialize for ResponseOutputItem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Tagged<'a> {
            Message(&'a OutputMessage),
            FunctionCall(&'a OutputFunctionCall),
            CustomToolCall(&'a OutputCustomToolCall),
            Reasoning(&'a OutputReasoning),
        }

        match self {
            Self::Message(v) => Tagged::Message(v).serialize(serializer),
            Self::FunctionCall(v) => Tagged::FunctionCall(v).serialize(serializer),
            Self::CustomToolCall(v) => Tagged::CustomToolCall(v).serialize(serializer),
            Self::Reasoning(v) => Tagged::Reasoning(v).serialize(serializer),
            Self::Other(v) => v.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ResponseOutputItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::missing_field("type"))?;
        match kind {
            "message" => serde_json::from_value(value).map(Self::Message),
            "function_call" => {
                let signature =
                    crate::inference::cloud::chat_completions::signature(&value).map(str::to_owned);
                serde_json::from_value(value).map(|mut call: OutputFunctionCall| {
                    call.thought_signature = signature;
                    Self::FunctionCall(call)
                })
            }
            "custom_tool_call" => serde_json::from_value(value).map(Self::CustomToolCall),
            "reasoning" => serde_json::from_value(value).map(Self::Reasoning),
            _ => return Ok(Self::Other(value)),
        }
        .map_err(serde::de::Error::custom)
    }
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
            content: if let Some(text) = message
                .content
                .iter()
                .map(ResponseContentPart::as_text)
                .collect::<Option<String>>()
            {
                Value::String(text)
            } else {
                serde_json::json!(message.content)
            },
            tool_calls: None,
            tool_call_id: None,
        },
        ResponseOutputItem::FunctionCall(call) => ResponseInputItem::FunctionCall {
            thought_signature: call.thought_signature.clone().or_else(|| {
                call.metadata
                    .as_ref()
                    .and_then(crate::inference::cloud::chat_completions::signature)
                    .map(str::to_owned)
            }),
            namespace: call.namespace.clone(),
            call_id: call.call_id.clone(),
            name: call.name.clone(),
            arguments: call.arguments.clone(),
        },
        ResponseOutputItem::CustomToolCall(call) => ResponseInputItem::CustomToolCall {
            namespace: call.namespace.clone(),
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
        ResponseOutputItem::Other(value) => ResponseInputItem::Other(value.clone()),
    });
    record.into_iter().chain(items).collect()
}

impl ResponseOutputItem {
    pub fn item_type(&self) -> &str {
        match self {
            Self::Message(_) => "message",
            Self::CustomToolCall(_) => "custom_tool_call",
            Self::FunctionCall(_) => "function_call",
            Self::Reasoning(_) => "reasoning",
            Self::Other(value) => value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        }
    }
}
