//! Lossless Anthropic signed/redacted reasoning, distinct from OpenAI encrypted content.
use serde_json::{Value, json};

use super::cloud::ProviderChunk;
use super::{ContentBlock, InferenceError};

pub fn is_anthropic_model(model: &str) -> bool {
    let model = model
        .trim()
        .strip_prefix("proxy-credits:")
        .unwrap_or(model.trim());
    model.to_ascii_lowercase().starts_with("anthropic/")
}

pub fn is_anthropic_model_id(model: &super::ModelId) -> bool {
    model.api_format == super::ApiFormat::Messages
        || model
            .auth_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("anthropic"))
        || is_anthropic_model(&model.name)
}

fn invalid() -> InferenceError {
    InferenceError::StreamParse("Invalid or incomplete Anthropic signed thinking block".into())
}

pub fn validate_block(block: &Value, complete: bool) -> Result<(), InferenceError> {
    let object = block.as_object().ok_or_else(invalid)?;
    match block["type"].as_str() {
        Some("thinking") => {
            if object
                .keys()
                .any(|key| !["type", "thinking", "signature"].contains(&key.as_str()))
                || !block["thinking"].is_string()
                || !block["signature"].is_string()
                || (complete && block["signature"].as_str().is_none_or(str::is_empty))
            {
                return Err(invalid());
            }
        }
        Some("redacted_thinking") => {
            if object
                .keys()
                .any(|key| !["type", "data"].contains(&key.as_str()))
                || block["data"].as_str().is_none_or(str::is_empty)
            {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    Ok(())
}

pub fn metadata(block: Value) -> Value {
    json!({"anthropic":{"thinking":[block]}})
}

/// Replay and persistence must preserve the entire declared provider state or fail.
pub fn strict_blocks_from_metadata(metadata: Option<&Value>) -> Result<Vec<Value>, InferenceError> {
    let Some(anthropic) = metadata.and_then(|value| value.get("anthropic")) else {
        return Ok(Vec::new());
    };
    let Some(thinking) = anthropic.as_object().ok_or_else(invalid)?.get("thinking") else {
        return Ok(Vec::new());
    };
    let blocks = thinking.as_array().ok_or_else(invalid)?;
    if blocks.is_empty() {
        return Err(invalid());
    }
    for block in blocks {
        validate_block(block, true)?;
    }
    Ok(blocks.clone())
}

/// Best-effort display extraction. Never use this to construct replay history.
pub fn blocks_from_metadata(metadata: Option<&Value>) -> Vec<Value> {
    strict_blocks_from_metadata(metadata).unwrap_or_default()
}

pub fn history_blocks(content: &[ContentBlock]) -> Vec<Value> {
    content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ProviderReasoning { provider, block } if provider == "anthropic" => {
                Some(block.clone())
            }
            _ => None,
        })
        .collect()
}

#[derive(Default)]
pub struct ThinkingStreamState {
    current: Option<Value>,
}

impl ThinkingStreamState {
    pub fn finish(&mut self) -> Result<Vec<ProviderChunk>, InferenceError> {
        let Some(block) = self.current.take() else {
            return Ok(Vec::new());
        };
        validate_block(&block, true)?;
        Ok(vec![
            ProviderChunk::ReasoningMetadata(metadata(block)),
            ProviderChunk::ReasoningEnd,
        ])
    }

    pub fn ingest(&mut self, value: &Value) -> Result<Vec<ProviderChunk>, InferenceError> {
        // Nonstreaming assistant messages contain completed blocks. Streaming
        // deltas contain one start/thinking_delta/signature_delta object.
        if let Some(blocks) = value.as_array() {
            let mut events = self.finish()?;
            for block in blocks {
                validate_block(block, true)?;
                events.push(ProviderChunk::ReasoningStart(metadata(block.clone())));
                if let Some(text) = block["thinking"].as_str().filter(|text| !text.is_empty()) {
                    events.push(ProviderChunk::ReasoningDelta(text.into()));
                }
                events.push(ProviderChunk::ReasoningEnd);
            }
            return Ok(events);
        }
        match value["type"].as_str() {
            Some("thinking" | "redacted_thinking") => {
                let mut events = self.finish()?;
                validate_block(value, false)?;
                events.push(ProviderChunk::ReasoningStart(metadata(value.clone())));
                if let Some(text) = value["thinking"].as_str().filter(|text| !text.is_empty()) {
                    events.push(ProviderChunk::ReasoningDelta(text.into()));
                }
                if value["type"] == "redacted_thinking" {
                    events.push(ProviderChunk::ReasoningEnd);
                } else {
                    self.current = Some(value.clone());
                }
                Ok(events)
            }
            Some("thinking_delta") => {
                let block = self.current.as_mut().ok_or_else(invalid)?;
                let delta = value["thinking"].as_str().ok_or_else(invalid)?;
                if !block["signature"].as_str().ok_or_else(invalid)?.is_empty() {
                    return Err(invalid());
                }
                let mut text = block["thinking"].as_str().ok_or_else(invalid)?.to_string();
                text.push_str(delta);
                block["thinking"] = Value::String(text);
                Ok(if delta.is_empty() {
                    vec![]
                } else {
                    vec![ProviderChunk::ReasoningDelta(delta.into())]
                })
            }
            Some("signature_delta") => {
                let block = self.current.as_mut().ok_or_else(invalid)?;
                let delta = value["signature"].as_str().ok_or_else(invalid)?;
                let mut signature = block["signature"].as_str().ok_or_else(invalid)?.to_string();
                signature.push_str(delta);
                block["signature"] = Value::String(signature);
                // Signature fragments may span chunks. Finalize only when the
                // next content/tool/terminal chunk proves this block ended.
                Ok(Vec::new())
            }
            _ => Err(invalid()),
        }
    }
}
