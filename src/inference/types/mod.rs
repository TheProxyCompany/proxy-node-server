//! Core types for the unified inference layer.
//!
//! InferenceRequest exposes the full orchard feature set. Cloud backends
//! use what they support and gracefully ignore the rest.

#![allow(unused_imports)]
pub mod image_source;
pub mod media;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// API format identifier.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ApiFormat {
    /// OpenAI Responses API / Open Responses wire format
    Responses,
    /// OpenAI Chat Completions wire format
    ChatCompletions,
    /// Anthropic Messages wire format
    Messages,
    /// Google Gemini GenerateContent wire format
    GenerateContent,
}

impl ApiFormat {
    /// Get the display name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Responses => "Responses",
            Self::ChatCompletions => "Chat Completions",
            Self::Messages => "Messages",
            Self::GenerateContent => "Generate Content",
        }
    }
}

/// Model identifier with API format routing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModelId {
    /// API format
    pub api_format: ApiFormat,
    /// Model name (e.g., "moondream3", "claude-sonnet-4-20250514", "gpt-4o")
    pub name: String,
    /// Internal proof of a logical registry selection's paid cloud model ID.
    /// Never accepted from serialized/client model data.
    #[serde(skip)]
    pub proxy_credits_model: Option<ProxyCreditsModelHint>,
    /// Internal per-seat or gateway routing preference override.
    #[serde(skip)]
    pub explicit_use_proxy_credits: Option<bool>,
    /// True when a loadout or seat explicitly selected a BYOK provider rather
    /// than `"proxy-credits"`, so BYOK runs first with Proxy Credits failover.
    #[serde(skip)]
    pub prefer_byok_route: bool,
    /// True when a loadout or seat opted into the local OpenAI ChatGPT/Codex OAuth subscription.
    #[serde(skip)]
    pub use_own_subscription: bool,
    /// Optional OpenAI-compatible base URL override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional credential provider override for OpenAI-compatible routing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_provider: Option<String>,
    /// Optional provider-specific request config payload from model catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_config: Option<Value>,
    /// Optional synced model capabilities JSON from the Proxy model registry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
    /// Optional fallback route when the primary provider has no BYOK key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_route: Option<FallbackRoute>,
    /// Mesh device id to run local inference on, when it is not this device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_device: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProxyCreditsModelHint {
    pub api_model_id: String,
    pub stripe_model_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FallbackRoute {
    pub api_format: ApiFormat,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub auth_provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_config: Option<Value>,
}

impl ModelId {
    /// Create an Orchard model ID.
    /// Model name resolves via ModelRegistry to Hugging Face cache.
    pub fn orchard(name: impl Into<String>) -> Self {
        Self {
            api_format: ApiFormat::Responses,
            name: name.into(),
            proxy_credits_model: None,
            explicit_use_proxy_credits: None,
            prefer_byok_route: false,
            use_own_subscription: false,
            endpoint: None,
            auth_provider: Some("orchard".to_string()),
            request_config: None,
            capabilities: None,
            fallback_route: None,
            target_device: None,
        }
    }

    /// Create a Responses API model ID.
    pub fn responses(model: impl Into<String>) -> Self {
        Self {
            api_format: ApiFormat::Responses,
            name: model.into(),
            proxy_credits_model: None,
            explicit_use_proxy_credits: None,
            prefer_byok_route: false,
            use_own_subscription: false,
            endpoint: None,
            auth_provider: None,
            request_config: None,
            capabilities: None,
            fallback_route: None,
            target_device: None,
        }
    }

    /// Create a Chat Completions API model ID.
    pub fn chat_completions(model: impl Into<String>) -> Self {
        Self {
            api_format: ApiFormat::ChatCompletions,
            name: model.into(),
            proxy_credits_model: None,
            explicit_use_proxy_credits: None,
            prefer_byok_route: false,
            use_own_subscription: false,
            endpoint: None,
            auth_provider: None,
            request_config: None,
            capabilities: None,
            fallback_route: None,
            target_device: None,
        }
    }

    /// Create a Messages API model ID.
    pub fn messages(model: impl Into<String>) -> Self {
        Self {
            api_format: ApiFormat::Messages,
            name: model.into(),
            proxy_credits_model: None,
            explicit_use_proxy_credits: None,
            prefer_byok_route: false,
            use_own_subscription: false,
            endpoint: None,
            auth_provider: None,
            request_config: None,
            capabilities: None,
            fallback_route: None,
            target_device: None,
        }
    }

    /// Create a Generate Content API model ID.
    pub fn generate_content(model: impl Into<String>) -> Self {
        Self {
            api_format: ApiFormat::GenerateContent,
            name: model.into(),
            proxy_credits_model: None,
            explicit_use_proxy_credits: None,
            prefer_byok_route: false,
            use_own_subscription: false,
            endpoint: None,
            auth_provider: None,
            request_config: None,
            capabilities: None,
            fallback_route: None,
            target_device: None,
        }
    }
}

/// Message role.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Assistant,
    System,
}

/// A message in the conversation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    pub content: Vec<ContentBlock>,
}

impl Message {
    /// Create a user message with text content.
    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            name: None,
            reasoning_content: None,
            content: vec![ContentBlock::Text {
                text: text.into(),
                cache_control: None,
            }],
        }
    }

    /// Create an assistant message with text content.
    pub fn assistant(text: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            name: None,
            reasoning_content: None,
            content: vec![ContentBlock::Text {
                text: text.into(),
                cache_control: None,
            }],
        }
    }

    /// Create a system message.
    pub fn system(text: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            name: None,
            reasoning_content: None,
            content: vec![ContentBlock::Text {
                text: text.into(),
                cache_control: None,
            }],
        }
    }

    /// Create a tool result message.
    pub fn tool_result(
        tool_use_id: impl Into<String>,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self {
            role: Role::User,
            name: None,
            reasoning_content: None,
            content: vec![ContentBlock::ToolResult {
                tool_use_id: tool_use_id.into(),
                content: content.into(),
                is_error,
                cache_control: None,
                provider_metadata: None,
            }],
        }
    }

    /// Set the speaker name for multi-party attribution.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Content block within a message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    /// Text content. `cache_control` is the caller's prompt-cache mark, carried as sent.
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    /// Image content
    Image { source: ImageSource },
    /// Original provider-specific reasoning block, including opaque replay state.
    /// Only the originating provider may receive this block on a later turn.
    ProviderReasoning { provider: String, block: Value },
    /// Opaque native OpenAI Responses item (such as `web_search_call`,
    /// `file_search_call`, `code_interpreter_call`, or `mcp_call`) retained in
    /// turn order for lossless replay on native Responses routes.
    ResponsesItem { item: Value },
    /// Tool use (assistant requesting tool call)
    ToolUse {
        id: String,
        name: String,
        input: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_metadata: Option<Value>,
    },
    /// Tool result (user providing tool output)
    ToolResult {
        tool_use_id: String,
        content: String,
        #[serde(default)]
        is_error: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_metadata: Option<Value>,
    },
}

impl ContentBlock {
    /// Whether this is the local engine's replay state: the `"orchard"` namespace, whose
    /// block is `{"generation": {model, tokens, thinking}}`, the token ids of the turn it
    /// sits on. It goes back to the local engine only. No remote provider receives it,
    /// and nothing built for one may count it or act on its presence.
    pub fn is_local_engine_state(&self) -> bool {
        matches!(self, Self::ProviderReasoning { provider, .. } if provider == "orchard")
    }
}

pub fn reject_native_responses_items(messages: &[Message], route_name: &str) -> Result<(), String> {
    for message in messages {
        for block in &message.content {
            if let ContentBlock::ResponsesItem { item } = block {
                let item_type = item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err(format!(
                    "Responses input item '{item_type}' is not supported on {route_name} routes"
                ));
            }
        }
    }
    Ok(())
}

pub use image_source::*;
pub use media::*;
