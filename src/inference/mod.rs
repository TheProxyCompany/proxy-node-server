//! Cross-platform node inference layer: Open-Responses wire types, unified
//! `InferenceRequest`/`InferenceStream`, cloud provider wire adapters
//! (OpenAI Responses/ChatCompletions, Anthropic Messages, Google Gemini
//! `GenerateContent`, OpenRouter), `/inference/v1/*` Axum HTTP router,
//! Proxy Credits signed transport, and `.proxy.ing` cross-device SSE client.

pub mod anthropic_reasoning;
pub mod cloud;
pub mod content_cache;
pub mod credentials;
pub mod error;
pub mod http;
pub mod image_compress;
pub mod openrouter_reasoning;
pub mod proxy_credits;
pub mod remote_orchard;
pub mod responses_wire;
pub mod routing_types;
pub mod seat_usage;
pub mod stream;
pub mod types;
pub mod vision;

pub use credentials::{CredentialStore, EnvCredentialStore, MemoryCredentialStore};
pub use error::{InferenceError, provider_error_detail};
pub use responses_wire::{
    ModelLoadState, OutputStatus, ResponseEvent, ResponseObject, ResponseOutputItem, ResponseUsage,
    TurnUsageExtras, reasoning_item_text,
};
pub use routing_types::{
    FailoverPolicy, RouteAttempt, RouteError, RouteFailure, RouteKind, is_local_provider,
};
pub use stream::{CancelFn, InferenceStream};
pub use types::*;
pub use vision::{VisionDescription, VisionPoint, VisionPoints};

pub fn provider_reasoning_blocks(
    metadata: Option<&serde_json::Value>,
) -> Result<Vec<ContentBlock>, InferenceError> {
    let mut blocks = anthropic_reasoning::strict_blocks_from_metadata(metadata)?
        .into_iter()
        .map(|block| ContentBlock::ProviderReasoning {
            provider: "anthropic".into(),
            block,
        })
        .collect::<Vec<_>>();
    let openrouter = openrouter_reasoning::strict_details_from_metadata(metadata)?;
    if !blocks.is_empty() && !openrouter.is_empty() {
        return Err(InferenceError::StreamParse(
            "Mixed provider reasoning metadata".into(),
        ));
    }
    blocks.extend(
        openrouter
            .into_iter()
            .map(|block| ContentBlock::ProviderReasoning {
                provider: "openrouter".into(),
                block,
            }),
    );
    if let Some(block) = metadata.and_then(cloud::chat_completions::google_tool_metadata) {
        if !blocks.is_empty() {
            return Err(InferenceError::StreamParse(
                "Mixed provider reasoning metadata".into(),
            ));
        }
        blocks.push(ContentBlock::ProviderReasoning {
            provider: "google".into(),
            block,
        });
    }
    Ok(blocks)
}

pub fn is_transient_upstream_error_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if [
        "unauthorized",
        "forbidden",
        "permission_denied",
        "context_length_exceeded",
        "maximum context length",
        "prompt is too long",
        "input is too long",
        "request_too_large",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return false;
    }
    const TRANSIENT_MARKERS: &[&str] = &[
        "inference_upstream_unavailable",
        "upstream stream closed unexpectedly",
        "upstream stream ended before completion",
        "upstream inference stream ended before completion",
        "upstream response incomplete",
        "peer disconnected",
        "error decoding response body",
        "connection reset",
        "broken pipe",
        "unexpected eof",
        "bad_gateway",
        "bad gateway",
        "service_unavailable",
        "service unavailable",
        "service is currently unavailable",
        "gateway_timeout",
        "gateway timeout",
        "overloaded",
        "temporarily unavailable",
        "api error: 502",
        "api error: 503",
        "api error: 504",
        "answered 502",
        "answered 503",
        "answered 504",
    ];
    TRANSIENT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}
