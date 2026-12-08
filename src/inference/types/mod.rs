//! Core types for the unified inference layer.
//!
//! InferenceRequest exposes the full orchard feature set. Cloud backends
//! use what they support and gracefully ignore the rest.

#![allow(unused_imports)]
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

/// Image source for multimodal content.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImageSource {
    /// Base64-encoded image data
    Base64 { media_type: String, data: String },
    /// URL reference with optional caller-declared MIME type
    Url {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
}

use crate::inference::content_cache;
use content_cache::{is_normalized_base64, resolve_proxy_content_url};
pub use content_cache::{register_content_data_dir, warm_content_image_cache};

impl ImageSource {
    /// Parse a `data:<mime>;base64,<data>` URI or `proxy://content/<sha>` URI into
    /// normalized `ImageSource::Base64`, or a regular URI into `ImageSource::Url`.
    pub fn from_url_or_data_uri(url: &str) -> Self {
        Self::from_url_with_media_type(url, None)
    }

    /// Parse a URI with an optional caller-declared MIME type (such as Gemini `fileData.mimeType`).
    pub fn from_url_with_media_type(url: &str, declared_media_type: Option<&str>) -> Self {
        let trimmed = url.trim();
        let normalized_declared = declared_media_type.and_then(|raw| {
            let trimmed_mime = raw.trim();
            if is_missing_or_generic_media_type(Some(trimmed_mime)) {
                map_uti_or_alias_to_mime(trimmed_mime).map(str::to_string)
            } else {
                Some(resolve_media_type(Some(trimmed_mime), None, None))
            }
        });
        if let Some((uri_media_type, payload)) = parse_data_uri(trimmed) {
            let mime = uri_media_type
                .or(normalized_declared.as_deref())
                .unwrap_or_default();
            Self::normalized_base64(mime, payload)
        } else if let Some(resolved) = resolve_proxy_content_url(trimmed) {
            resolved
        } else {
            Self::Url {
                url: trimmed.to_string(),
                media_type: normalized_declared,
            }
        }
    }

    /// Normalize a base64 payload (stripping optional `data:...;base64,` prefix,
    /// whitespace/newlines, and URL-safe/unpadded alphabet) and resolve its MIME type
    /// via magic-byte sniffing when missing, generic, or a macOS UTI.
    pub fn normalized_base64(media_type: &str, data: &str) -> Self {
        if is_normalized_base64(media_type, data) {
            return Self::Base64 {
                media_type: media_type.to_string(),
                data: data.to_string(),
            };
        }
        let (effective_media_type, payload) = match parse_data_uri(data) {
            Some((uri_mime, inner_payload)) => {
                let chosen = if is_missing_or_generic_media_type(Some(media_type)) {
                    uri_mime.unwrap_or(media_type)
                } else {
                    media_type
                };
                (chosen, inner_payload)
            }
            None => (media_type, data),
        };

        if let Some(decoded) = decode_flexible_base64(payload) {
            use base64::Engine as _;
            use base64::engine::general_purpose::STANDARD;
            let resolved_media_type =
                resolve_media_type(Some(effective_media_type), None, Some(&decoded));
            Self::Base64 {
                media_type: resolved_media_type,
                data: STANDARD.encode(&decoded),
            }
        } else {
            let resolved_media_type = resolve_media_type(Some(effective_media_type), None, None);
            let clean_data: String = payload
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            Self::Base64 {
                media_type: resolved_media_type,
                data: clean_data,
            }
        }
    }

    /// Normalize `ImageSource` before dispatching to captioning or a provider adapter.
    pub fn into_normalized(self) -> Self {
        match self {
            Self::Url { url, media_type } => {
                Self::from_url_with_media_type(&url, media_type.as_deref())
            }
            Self::Base64 {
                ref media_type,
                ref data,
            } if is_normalized_base64(media_type, data) => self,
            Self::Base64 { media_type, data } => Self::normalized_base64(&media_type, &data),
        }
    }

    /// Serialize as a `data:<media_type>;base64,<data>` URI or return the URL as-is.
    pub fn to_url_string(&self) -> String {
        match self {
            Self::Base64 { media_type, data } => format!("data:{media_type};base64,{data}"),
            Self::Url { url, .. } => url.clone(),
        }
    }

    /// True when this inline or URL media source carries video rather than a still image.
    pub fn is_video(&self) -> bool {
        fn mime_is_video(raw: &str) -> bool {
            if let Some(mapped) = map_uti_or_alias_to_mime(raw) {
                return mapped.starts_with("video/");
            }
            raw.trim()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("video/"))
        }

        match self {
            Self::Base64 { media_type, .. } => mime_is_video(media_type),
            Self::Url { url, media_type } => {
                if let Some(declared) = media_type.as_deref().filter(|s| !s.trim().is_empty()) {
                    mime_is_video(declared)
                } else if let Some((Some(uri_mime), _)) = parse_data_uri(url) {
                    mime_is_video(uri_mime)
                } else {
                    media_type_from_path_or_url(url).is_some_and(|mime| mime.starts_with("video/"))
                }
            }
        }
    }
}

pub use media::*;
