#![allow(unused_imports)]
pub mod normalize;

use std::collections::HashSet;

use crate::inference::anthropic_reasoning;
use crate::inference::cloud::chat_completions::google_tool_metadata;
use crate::inference::http::ReadyModel;
use crate::inference::{
    ContentBlock, ImageSource, InferenceRequest, Message, Role, Tool, ToolChoice,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: Clone> OneOrMany<T> {
    pub(crate) fn broadcast(&self, batch_size: usize, field_name: &str) -> Result<Vec<T>, String> {
        match self {
            Self::One(value) => Ok(vec![value.clone(); batch_size]),
            Self::Many(values) if values.len() == batch_size => Ok(values.clone()),
            Self::Many(values) if values.len() == 1 => Ok(vec![values[0].clone(); batch_size]),
            Self::Many(values) => Err(format!(
                "Length of '{field_name}' ({}) does not match batch size {batch_size}.",
                values.len()
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum StopField {
    Single(String),
    ManyStrings(Vec<String>),
    PerBatch(Vec<Vec<String>>),
    OptionalBatch(Vec<Option<Vec<String>>>),
}

impl StopField {
    pub(crate) fn normalize(&self, batch_size: usize) -> Result<Vec<Vec<String>>, String> {
        match self {
            Self::Single(value) => Ok(vec![vec![value.clone()]; batch_size]),
            Self::ManyStrings(values) => {
                if values.is_empty() {
                    return Ok(vec![Vec::new(); batch_size]);
                }
                Ok(vec![values.clone(); batch_size])
            }
            Self::PerBatch(values) if values.len() == batch_size => Ok(values.clone()),
            Self::PerBatch(values) if values.len() == 1 => Ok(vec![values[0].clone(); batch_size]),
            Self::PerBatch(values) => Err(format!(
                "Length of 'stop' ({}) does not match batch size {batch_size}.",
                values.len()
            )),
            Self::OptionalBatch(values) if values.len() == batch_size => Ok(values
                .iter()
                .map(|entry| entry.clone().unwrap_or_default())
                .collect()),
            Self::OptionalBatch(values) if values.len() == 1 => {
                Ok(vec![values[0].clone().unwrap_or_default(); batch_size])
            }
            Self::OptionalBatch(values) => Err(format!(
                "Length of 'stop' ({}) does not match batch size {batch_size}.",
                values.len()
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum ReasoningValue {
    Bool(bool),
    Effort(String),
    Object { effort: String },
}

impl ReasoningValue {
    pub(crate) fn normalize(&self) -> Result<Option<String>, String> {
        match self {
            Self::Bool(false) => Ok(Some("none".to_string())),
            Self::Bool(true) => Ok(Some("medium".to_string())),
            Self::Effort(value) => normalize_reasoning_effort(value),
            Self::Object { effort } => normalize_reasoning_effort(effort),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum ContentPart {
    #[serde(rename = "text")]
    Text {
        text: String,
        #[serde(default)]
        cache_control: Option<Value>,
    },
    #[serde(rename = "image_url")]
    ImageUrl {
        image_url: ImageUrlRef,
        #[serde(default)]
        cache_control: Option<Value>,
    },
    #[serde(rename = "video_url")]
    VideoUrl {
        video_url: ImageUrlRef,
        #[serde(default)]
        cache_control: Option<Value>,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ImageUrlRef {
    pub(crate) url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawContentPart {
    Plain(String),
    Typed(ContentPart),
    Other(Value),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum MessageContent {
    Text(String),
    Parts(Vec<RawContentPart>),
}

impl MessageContent {
    pub(crate) fn blocks(&self) -> Result<Vec<ContentBlock>, String> {
        match self {
            Self::Text(text) => Ok(vec![ContentBlock::Text {
                text: text.clone(),
                cache_control: None,
            }]),
            Self::Parts(parts) => parts
                .iter()
                .map(|part| match part {
                    RawContentPart::Plain(text) => Ok(ContentBlock::Text {
                        text: text.clone(),
                        cache_control: None,
                    }),
                    RawContentPart::Typed(ContentPart::Text {
                        text,
                        cache_control,
                    }) => Ok(ContentBlock::Text {
                        text: text.clone(),
                        cache_control: cache_control.clone().filter(|mark| !mark.is_null()),
                    }),
                    RawContentPart::Typed(
                        ContentPart::ImageUrl {
                            image_url: media_url,
                            ..
                        }
                        | ContentPart::VideoUrl {
                            video_url: media_url,
                            ..
                        },
                    ) => Ok(ContentBlock::Image {
                        source: ImageSource::from_url_or_data_uri(&media_url.url),
                    }),
                    RawContentPart::Other(raw) => match raw.get("type").and_then(Value::as_str) {
                        Some("text") => Err("text required".into()),
                        Some("image_url") => Err("image_url.url required".into()),
                        Some("video_url") => Err("video_url.url required".into()),
                        _ => Err(format!("Unsupported chat content type '{}'", raw["type"])),
                    },
                })
                .collect(),
        }
    }

    /// The last prompt-cache mark any part carries.
    pub(crate) fn cache_mark(&self) -> Option<Value> {
        let Self::Parts(parts) = self else {
            return None;
        };
        parts.iter().rev().find_map(|part| match part {
            RawContentPart::Typed(
                ContentPart::Text { cache_control, .. }
                | ContentPart::ImageUrl { cache_control, .. }
                | ContentPart::VideoUrl { cache_control, .. },
            ) => cache_control.clone().filter(|mark| !mark.is_null()),
            _ => None,
        })
    }

    pub(crate) fn tool_result_text_and_images(
        &self,
    ) -> Result<(String, Vec<ContentBlock>), String> {
        match self {
            Self::Text(text) => Ok((text.clone(), Vec::new())),
            Self::Parts(parts) => {
                let mut out = String::new();
                let mut images = Vec::new();
                for part in parts {
                    match part {
                        RawContentPart::Plain(text)
                        | RawContentPart::Typed(ContentPart::Text { text, .. }) => {
                            if !out.is_empty() {
                                out.push('\n');
                            }
                            out.push_str(text.as_str());
                        }
                        RawContentPart::Typed(
                            ContentPart::ImageUrl {
                                image_url: media_url,
                                ..
                            }
                            | ContentPart::VideoUrl {
                                video_url: media_url,
                                ..
                            },
                        ) => {
                            images.push(ContentBlock::Image {
                                source: ImageSource::from_url_or_data_uri(&media_url.url),
                            });
                        }
                        RawContentPart::Other(raw) => {
                            return match raw.get("type").and_then(Value::as_str) {
                                Some("text") => Err("text required".into()),
                                Some("image_url") => Err("image_url.url required".into()),
                                Some("video_url") => Err("video_url.url required".into()),
                                _ => {
                                    Err(format!("Unsupported chat content type '{}'", raw["type"]))
                                }
                            };
                        }
                    }
                }
                Ok((out, images))
            }
        }
    }
}

pub(crate) fn null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ChatMessage {
    #[serde(flatten)]
    signature_aliases: Value,
    #[serde(default)]
    pub(crate) reasoning_details: Option<Vec<Value>>,
    #[serde(default)]
    pub(crate) extra_content: Option<Value>,
    #[serde(default)]
    pub(crate) role: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) content: Option<MessageContent>,
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    pub(crate) tool_calls: Vec<Value>,
    #[serde(default)]
    pub(crate) tool_call_id: Option<String>,
    #[serde(default)]
    pub(crate) is_error: Option<bool>,
    #[serde(default)]
    pub(crate) reasoning_content: Option<String>,
    #[serde(default)]
    pub(crate) generation: Option<Value>,
    #[serde(default)]
    pub(crate) cache_control: Option<Value>,
}

impl ChatMessage {
    pub(crate) fn to_inference_message(&self) -> Result<Message, String> {
        let normalized_role = self
            .role
            .as_deref()
            .unwrap_or("user")
            .trim()
            .to_ascii_lowercase();

        let name = self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if normalized_role == "tool" {
            let call_id = self
                .tool_call_id
                .as_deref()
                .ok_or_else(|| "tool messages must include tool_call_id".to_string())?;
            let (text, images) = self
                .content
                .as_ref()
                .map(MessageContent::tool_result_text_and_images)
                .transpose()?
                .unwrap_or_default();
            // A mark anywhere on a tool message closes its tool result.
            let cache_control = self
                .cache_control
                .clone()
                .filter(|mark| !mark.is_null())
                .or_else(|| self.content.as_ref().and_then(MessageContent::cache_mark));
            let is_error = self
                .is_error
                .unwrap_or_else(|| text.trim_start().starts_with("error:"));
            let mut content = vec![ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text,
                is_error,
                cache_control,
                provider_metadata: None,
            }];
            content.extend(images);
            return Ok(Message {
                role: Role::User,
                name,
                reasoning_content: None,
                content,
            });
        }

        let role = match normalized_role.as_str() {
            "user" => Role::User,
            "assistant" => Role::Assistant,
            "system" | "developer" => Role::System,
            other => return Err(format!("Unsupported role '{other}'.")),
        };

        let mut content = Vec::new();
        if self.reasoning_details.is_some() && self.extra_content.is_some() {
            return Err(
                "Mixed native extra_content and OpenRouter reasoning_details is not supported"
                    .into(),
            );
        }
        if let Some(details) = &self.reasoning_details {
            if role != Role::Assistant {
                return Err("OpenRouter reasoning history requires an assistant message".into());
            }
            for detail in details {
                crate::inference::openrouter_reasoning::validate_detail(detail)
                    .map_err(|error| error.to_string())?;
                content.push(ContentBlock::ProviderReasoning {
                    provider: "openrouter".into(),
                    block: detail.clone(),
                });
            }
        }
        if let Some(extra) = &self.extra_content {
            if role != Role::Assistant {
                return Err("Thinking history requires an assistant message".into());
            }
            if extra.as_object().is_none_or(|fields| fields.len() != 1) {
                return Err("Unsupported chat extra_content".into());
            }
            if extra.get("google").is_some() {
                let block =
                    google_tool_metadata(extra).ok_or("Invalid Google thought signature")?;
                content.push(ContentBlock::ProviderReasoning {
                    provider: "google".into(),
                    block,
                });
            } else {
                let blocks = extra["anthropic"]["thinking"]
                    .as_array()
                    .ok_or("Unsupported chat extra_content")?;
                for block in blocks {
                    anthropic_reasoning::validate_block(block, true)
                        .map_err(|error| error.to_string())?;
                    content.push(ContentBlock::ProviderReasoning {
                        provider: "anthropic".into(),
                        block: block.clone(),
                    });
                }
            }
        } else if role == Role::Assistant
            && self.reasoning_details.is_none()
            && let Some(block) = google_tool_metadata(&self.signature_aliases)
        {
            content.push(ContentBlock::ProviderReasoning {
                provider: "google".into(),
                block,
            });
        }
        if let Some(message_content) = &self.content {
            content.extend(message_content.blocks()?);
        }
        // A mark on the message itself closes its last text block.
        if let Some(ContentBlock::Text { cache_control, .. }) = content
            .iter_mut()
            .rfind(|block| matches!(block, ContentBlock::Text { .. }))
            && cache_control.is_none()
        {
            *cache_control = self.cache_control.clone().filter(|mark| !mark.is_null());
        }

        for tool_call in &self.tool_calls {
            if let Some(block) = tool_call_to_block(tool_call)? {
                content.push(block);
            }
        }

        let assistant = role == Role::Assistant;
        if let Some(generation) = self.generation.as_ref().filter(|_| assistant) {
            content.push(ContentBlock::ProviderReasoning {
                provider: "orchard".into(),
                block: json!({ "generation": generation }),
            });
        }

        Ok(Message {
            role,
            name,
            reasoning_content: self
                .reasoning_content
                .clone()
                .filter(|text| assistant && !text.is_empty()),
            content,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ChatCompletionRequest {
    pub(crate) model: String,
    pub(crate) messages: OneOrMany<Vec<ChatMessage>>,
    #[serde(default, alias = "max_tokens")]
    pub(crate) max_completion_tokens: Option<OneOrMany<i32>>,
    #[serde(default)]
    pub(crate) temperature: Option<OneOrMany<f64>>,
    #[serde(default)]
    pub(crate) top_p: Option<OneOrMany<f64>>,
    #[serde(default)]
    pub(crate) top_k: Option<OneOrMany<i32>>,
    #[serde(default)]
    pub(crate) min_p: Option<OneOrMany<f64>>,
    #[serde(default)]
    pub(crate) logprobs: Option<OneOrMany<bool>>,
    #[serde(default)]
    pub(crate) parallel_tool_calls: Option<bool>,
    #[serde(default)]
    pub(crate) tool_choice: Option<Value>,
    #[serde(default)]
    pub(crate) tools: Option<OneOrMany<Vec<Value>>>,
    #[serde(default)]
    pub(crate) top_logprobs: Option<OneOrMany<i32>>,
    #[serde(default)]
    pub(crate) response_format: Option<OneOrMany<Option<Value>>>,
    #[serde(default)]
    pub(crate) stop: Option<StopField>,
    #[serde(default)]
    pub(crate) task: Option<OneOrMany<Option<String>>>,
    #[serde(default)]
    pub(crate) reasoning: Option<OneOrMany<Option<ReasoningValue>>>,
    #[serde(default)]
    pub(crate) reasoning_effort: Option<OneOrMany<Option<String>>>,
    #[serde(default)]
    pub(crate) stream: Option<bool>,
    #[serde(default)]
    pub(crate) stream_options: Option<Value>,
    #[serde(default)]
    pub(crate) cache_control: Option<Value>,
    #[serde(default)]
    pub(crate) best_of: Option<OneOrMany<i32>>,
    #[serde(default = "default_candidate_count")]
    pub(crate) n: i32,
}

pub(crate) fn default_candidate_count() -> i32 {
    1
}

pub(crate) use normalize::*;
