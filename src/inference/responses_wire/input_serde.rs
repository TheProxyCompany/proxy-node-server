use super::{FunctionCallOutputContent, ResponseInputItem, is_hosted_response_item};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TaggedInputItem {
    Message {
        role: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        reasoning_content: Option<String>,
        #[serde(default)]
        content: Value,
        #[serde(default)]
        tool_calls: Option<Vec<Value>>,
        #[serde(default)]
        tool_call_id: Option<String>,
    },
    FunctionCall {
        namespace: Option<String>,
        call_id: String,
        name: String,
        #[serde(default)]
        arguments: String,
    },
    CustomToolCall {
        namespace: Option<String>,
        call_id: String,
        name: String,
        #[serde(default)]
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
        #[serde(default)]
        summary: Option<Vec<Value>>,
        #[serde(default)]
        content: Option<Vec<Value>>,
        #[serde(default)]
        encrypted_content: Option<String>,
        #[serde(default)]
        provider_metadata: Option<Value>,
    },
    Generation {
        model: String,
        tokens: Vec<i32>,
        #[serde(default)]
        thinking: bool,
    },
}

impl Serialize for ResponseInputItem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum TaggedRef<'a> {
            Message {
                role: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                name: &'a Option<String>,
                #[serde(skip_serializing_if = "Option::is_none")]
                reasoning_content: &'a Option<String>,
                content: &'a Value,
                #[serde(skip_serializing_if = "Option::is_none")]
                tool_calls: &'a Option<Vec<Value>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                tool_call_id: &'a Option<String>,
            },
            FunctionCall {
                #[serde(skip_serializing_if = "Option::is_none")]
                namespace: &'a Option<String>,
                #[serde(skip_serializing_if = "Option::is_none")]
                thought_signature: &'a Option<String>,
                call_id: &'a str,
                name: &'a str,
                arguments: &'a str,
            },
            CustomToolCall {
                #[serde(skip_serializing_if = "Option::is_none")]
                namespace: &'a Option<String>,
                call_id: &'a str,
                name: &'a str,
                input: &'a str,
            },
            CustomToolCallOutput {
                call_id: &'a str,
                output: &'a FunctionCallOutputContent,
            },
            FunctionCallOutput {
                call_id: &'a str,
                output: &'a FunctionCallOutputContent,
            },
            Reasoning {
                #[serde(skip_serializing_if = "Option::is_none")]
                summary: &'a Option<Vec<Value>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                content: &'a Option<Vec<Value>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                encrypted_content: &'a Option<String>,
                #[serde(skip_serializing_if = "Option::is_none")]
                provider_metadata: &'a Option<Value>,
            },
            Generation {
                model: &'a str,
                tokens: &'a [i32],
                thinking: bool,
            },
        }

        match self {
            Self::Message {
                role,
                name,
                reasoning_content,
                content,
                tool_calls,
                tool_call_id,
            } => TaggedRef::Message {
                role,
                name,
                reasoning_content,
                content,
                tool_calls,
                tool_call_id,
            }
            .serialize(serializer),
            Self::FunctionCall {
                thought_signature,
                namespace,
                call_id,
                name,
                arguments,
            } => TaggedRef::FunctionCall {
                thought_signature,
                namespace,
                call_id,
                name,
                arguments,
            }
            .serialize(serializer),
            Self::CustomToolCall {
                namespace,
                call_id,
                name,
                input,
            } => TaggedRef::CustomToolCall {
                namespace,
                call_id,
                name,
                input,
            }
            .serialize(serializer),
            Self::CustomToolCallOutput { call_id, output } => {
                TaggedRef::CustomToolCallOutput { call_id, output }.serialize(serializer)
            }
            Self::FunctionCallOutput { call_id, output } => {
                TaggedRef::FunctionCallOutput { call_id, output }.serialize(serializer)
            }
            Self::Reasoning {
                summary,
                content,
                encrypted_content,
                provider_metadata,
            } => TaggedRef::Reasoning {
                summary,
                content,
                encrypted_content,
                provider_metadata,
            }
            .serialize(serializer),
            Self::Generation {
                model,
                tokens,
                thinking,
            } => TaggedRef::Generation {
                model,
                tokens,
                thinking: *thinking,
            }
            .serialize(serializer),
            Self::Other(value) => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ResponseInputItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut value = Value::deserialize(deserializer)?;
        let obj = value
            .as_object()
            .ok_or_else(|| Error::custom("expected response input item object"))?;
        let kind = match obj.get("type").and_then(Value::as_str) {
            Some(kind) if !kind.is_empty() => kind.to_string(),
            Some(_) => {
                return Err(Error::custom(
                    "response input item 'type' must not be empty",
                ));
            }
            None if obj.contains_key("role") => "message".to_string(),
            None => return Err(Error::missing_field("type")),
        };
        match kind.as_str() {
            "message"
            | "function_call"
            | "custom_tool_call"
            | "custom_tool_call_output"
            | "function_call_output"
            | "reasoning"
            | "generation" => {
                if kind == "message"
                    && let Some(map) = value.as_object_mut()
                    && !map.contains_key("type")
                {
                    map.insert("type".to_string(), Value::String("message".to_string()));
                }
                let thought_signature = (kind == "function_call")
                    .then(|| {
                        crate::inference::cloud::chat_completions::signature(&value)
                            .map(str::to_owned)
                    })
                    .flatten();
                let tagged: TaggedInputItem =
                    serde_json::from_value(value).map_err(Error::custom)?;
                Ok(match tagged {
                    TaggedInputItem::Message {
                        role,
                        name,
                        reasoning_content,
                        content,
                        tool_calls,
                        tool_call_id,
                    } => Self::Message {
                        role,
                        name,
                        reasoning_content,
                        content,
                        tool_calls,
                        tool_call_id,
                    },
                    TaggedInputItem::FunctionCall {
                        namespace,
                        call_id,
                        name,
                        arguments,
                    } => Self::FunctionCall {
                        thought_signature,
                        namespace,
                        call_id,
                        name,
                        arguments,
                    },
                    TaggedInputItem::CustomToolCall {
                        namespace,
                        call_id,
                        name,
                        input,
                    } => Self::CustomToolCall {
                        namespace,
                        call_id,
                        name,
                        input,
                    },
                    TaggedInputItem::CustomToolCallOutput { call_id, output } => {
                        Self::CustomToolCallOutput { call_id, output }
                    }
                    TaggedInputItem::FunctionCallOutput { call_id, output } => {
                        Self::FunctionCallOutput { call_id, output }
                    }
                    TaggedInputItem::Reasoning {
                        summary,
                        content,
                        encrypted_content,
                        provider_metadata,
                    } => Self::Reasoning {
                        summary,
                        content,
                        encrypted_content,
                        provider_metadata,
                    },
                    TaggedInputItem::Generation {
                        model,
                        tokens,
                        thinking,
                    } => Self::Generation {
                        model,
                        tokens,
                        thinking,
                    },
                })
            }
            hosted if is_hosted_response_item(hosted) => Ok(Self::Other(value)),
            other => Err(Error::custom(format!(
                "unsupported Responses input item type '{other}'"
            ))),
        }
    }
}
