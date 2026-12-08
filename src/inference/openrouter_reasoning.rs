//! Preserve OpenRouter's reasoning_details sequence as its own opaque format.
//! Streaming arrays are concatenated in received order, not sorted by index or
//! converted into OpenAI encrypted_content / native Anthropic thinking blocks.
//! https://openrouter.ai/docs/guides/best-practices/reasoning-tokens#reasoning-details-api-shape
use super::{ContentBlock, InferenceError, cloud::ProviderChunk};
use serde_json::{Value, json};

fn invalid() -> InferenceError {
    InferenceError::StreamParse("Invalid OpenRouter reasoning_details state".into())
}

pub fn validate_detail(value: &Value) -> Result<(), InferenceError> {
    let detail = value.as_object().ok_or_else(invalid)?;
    if !matches!(
        value["type"].as_str(),
        Some("reasoning.text" | "reasoning.summary" | "reasoning.encrypted")
    ) {
        return Err(invalid());
    }
    // Fields can be absent/null in streaming fragments. Preserve every field,
    // including unknown extensions; validating never rewrites a signed value.
    for key in ["id", "text", "summary", "signature", "data", "format"] {
        if detail
            .get(key)
            .is_some_and(|field| !field.is_null() && !field.is_string())
        {
            return Err(invalid());
        }
    }
    if detail
        .get("index")
        .is_some_and(|index| !index.is_null() && index.as_u64().is_none())
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn strict_details_from_metadata(
    metadata: Option<&Value>,
) -> Result<Vec<Value>, InferenceError> {
    let Some(openrouter) = metadata.and_then(|v| v.get("openrouter")) else {
        return Ok(Vec::new());
    };
    let object = openrouter.as_object().ok_or_else(invalid)?;
    let Some(details) = object.get("reasoning_details") else {
        return Ok(Vec::new());
    };
    let details = details.as_array().ok_or_else(invalid)?;
    for detail in details {
        validate_detail(detail)?;
    }
    Ok(details.clone())
}

pub fn history_details(content: &[ContentBlock]) -> Vec<Value> {
    content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ProviderReasoning { provider, block } if provider == "openrouter" => {
                Some(block.clone())
            }
            _ => None,
        })
        .collect()
}

pub fn validate_history(content: &[ContentBlock]) -> Result<(), InferenceError> {
    for detail in history_details(content) {
        validate_detail(&detail)?;
    }
    Ok(())
}

#[derive(Default)]
pub struct ReasoningDetailsStreamState {
    details: Vec<Value>,
}
impl ReasoningDetailsStreamState {
    pub fn ingest(&mut self, value: &Value) -> Result<Vec<ProviderChunk>, InferenceError> {
        let details = value.as_array().ok_or_else(invalid)?;
        for detail in details {
            validate_detail(detail)?;
        }
        if details.is_empty() {
            return Ok(Vec::new());
        }
        let first = self.details.is_empty();
        self.details.extend(details.iter().cloned());
        // A complete prefix clone for every token chunk is quadratic. Buffer
        // the original fragments once and attach the full array only at the
        // content/tool/terminal boundary, before any tool can be dispatched.
        Ok(if first {
            vec![ProviderChunk::ReasoningStart(
                json!({"openrouter":{"reasoning_details":[]}}),
            )]
        } else {
            Vec::new()
        })
    }
    pub fn finish(&mut self) -> Vec<ProviderChunk> {
        if self.details.is_empty() {
            return Vec::new();
        }
        vec![
            ProviderChunk::ReasoningMetadata(
                json!({"openrouter":{"reasoning_details":std::mem::take(&mut self.details)}}),
            ),
            ProviderChunk::ReasoningEnd,
        ]
    }
}
