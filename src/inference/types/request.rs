//! Unified `InferenceRequest`, `ImageInputMode`, and core tool types.

#![allow(unused_imports)]
use super::*;

/// How image content should be presented to the selected backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageInputMode {
    /// Send image blocks natively unless the backend rejects them.
    #[default]
    Native,
    /// Convert image blocks into local Moondream captions before dispatch.
    LocalCaption,
}

/// Inference request with full orchard feature set.
///
/// Cloud backends use what they support and gracefully ignore the rest.
/// Orchard backend supports all parameters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InferenceRequest {
    // === Core parameters (all backends) ===
    /// Model to use
    pub model: ModelId,
    /// Conversation messages
    pub messages: Vec<Message>,
    /// Image handling policy for this request.
    #[serde(default, skip_serializing_if = "is_default_image_input_mode")]
    pub image_input_mode: ImageInputMode,
    /// System prompt
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Maximum tokens to generate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,

    // === Sampling parameters ===
    /// Temperature (0.0 - 2.0)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Top-p nucleus sampling (0.0 - 1.0)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f32>,
    /// Top-k sampling (orchard, some cloud backends)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_k: Option<i32>,
    /// Minimum probability threshold (orchard)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_p: Option<f64>,

    // === Repetition control ===
    /// Frequency penalty (-2.0 to 2.0, OpenAI-style)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frequency_penalty: Option<f64>,
    /// Presence penalty (-2.0 to 2.0, OpenAI-style)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presence_penalty: Option<f64>,
    /// Repetition penalty (orchard, 1.0 = no penalty)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repetition_penalty: Option<f64>,
    /// Context size for repetition penalty (orchard)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repetition_context_size: Option<i32>,

    // === Generation control ===
    /// Stop sequences
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_sequences: Option<Vec<String>>,
    /// Logit bias by token ID (orchard: i32 keys, cloud: string keys)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logit_bias: Option<HashMap<i32, f64>>,
    /// Random seed for reproducibility (orchard)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,

    // === Multi-candidate generation (orchard) ===
    /// Number of candidates to generate
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<i32>,
    /// Best-of sampling (generate more, return best)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_of: Option<i32>,
    /// Final candidates to return from best_of
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_candidates: Option<i32>,

    // === Tool use ===
    /// Prompt-rendered tool surface for local models.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_tools: Option<Vec<Tool>>,
    #[serde(skip)]
    pub native_responses: Option<std::sync::Arc<crate::inference::responses_wire::NativeResponses>>,
    /// Grammar/runtime tool surface for local models. Falls back to core_tools when absent or empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_tools: Option<Vec<Tool>>,
    /// Tool choice strategy
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    /// Whether the model may invoke multiple tools in parallel
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,

    // === Structured output ===
    /// JSON schema for structured output (orchard, OpenAI)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_format: Option<Value>,

    // === Advanced features (orchard) ===
    /// Enable reasoning/thinking mode
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<bool>,
    /// Reasoning effort level ("low", "medium", "high")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// Task name hint for model behavior
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_name: Option<String>,
    /// Number of top log probabilities to return
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_logprobs: Option<i32>,
}

pub fn is_default_image_input_mode(mode: &ImageInputMode) -> bool {
    *mode == ImageInputMode::Native
}

impl InferenceRequest {
    pub fn validate_responses_route(
        &self,
        uses_native_responses: bool,
    ) -> Result<(), crate::inference::InferenceError> {
        let Some(native) = self.native_responses.as_deref() else {
            return Ok(());
        };
        if uses_native_responses {
            let has_native_input = native.input.as_ref().is_some_and(|items| !items.is_empty());
            if !has_native_input && self.messages.is_empty() {
                return Err(crate::inference::InferenceError::InvalidRequest(
                    "Responses input must include at least one item".into(),
                ));
            }
            return Ok(());
        }
        native.validate_translated_route()?;
        if self.messages.is_empty() {
            return Err(crate::inference::InferenceError::InvalidRequest(
                "Responses input must include at least one representable message".into(),
            ));
        }
        Ok(())
    }

    /// Normalize all media sources in place (resolving `data:` URIs, `proxy://content/` URIs,
    /// generic MIME base64, and macOS UTIs) without fetching arbitrary remote URLs, and tighten
    /// multi-image requests so combined inline image bytes stay within gateway payload limits.
    pub fn normalize_media_sources(&mut self) {
        let mut image_count = 0usize;
        let mut total_b64_bytes = 0usize;
        for message in &mut self.messages {
            for block in &mut message.content {
                if let ContentBlock::Image { source } = block {
                    let taken = std::mem::replace(
                        source,
                        ImageSource::Url {
                            url: String::new(),
                            media_type: None,
                        },
                    );
                    *source = taken.into_normalized();
                    if let ImageSource::Base64 { media_type, data } = source
                        && media_type.starts_with("image/")
                        && media_type != "image/svg+xml"
                    {
                        image_count += 1;
                        total_b64_bytes = total_b64_bytes.saturating_add(data.len());
                    }
                }
            }
        }
        if total_b64_bytes > crate::inference::image_compress::MAX_REQUEST_TOTAL_IMAGE_BASE64_BYTES
            && image_count > 0
        {
            let budget = crate::inference::image_compress::per_image_byte_budget(image_count);
            for message in &mut self.messages {
                for block in &mut message.content {
                    if let ContentBlock::Image { source } = block {
                        source.compress_to_budget(budget);
                    }
                }
            }
        }
    }

    /// Reject any internal `proxy://` media URL that failed local store hydration so
    /// unresolved internal references never leak to external providers as raw URLs.
    pub fn reject_unresolved_internal_media(&self) -> Result<(), String> {
        for message in &self.messages {
            for block in &message.content {
                if let ContentBlock::Image {
                    source: ImageSource::Url { url, .. },
                } = block
                    && url.trim().starts_with("proxy://")
                {
                    return Err(format!(
                        "Unresolved internal content reference `{}`: backing file is missing or unreadable in the active Proxy content directory",
                        url.trim()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Create a new request with model and messages.
    pub fn new(model: ModelId, messages: Vec<Message>) -> Self {
        Self {
            model,
            messages,
            image_input_mode: ImageInputMode::Native,
            system: None,
            max_tokens: None,
            temperature: None,
            top_p: None,
            top_k: None,
            min_p: None,
            frequency_penalty: None,
            presence_penalty: None,
            repetition_penalty: None,
            repetition_context_size: None,
            stop_sequences: None,
            logit_bias: None,
            seed: None,
            n: None,
            best_of: None,
            final_candidates: None,
            core_tools: None,
            native_responses: None,
            active_tools: None,
            tool_choice: None,
            parallel_tool_calls: None,
            response_format: None,
            reasoning: None,
            reasoning_effort: None,
            task_name: None,
            top_logprobs: None,
        }
    }

    /// Set system prompt.
    pub fn with_system(mut self, system: impl Into<String>) -> Self {
        self.system = Some(system.into());
        self
    }

    /// Set image input handling.
    pub fn with_image_input_mode(mut self, mode: ImageInputMode) -> Self {
        self.image_input_mode = mode;
        self
    }

    /// Set max tokens.
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Set temperature.
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Set top_p.
    pub fn with_top_p(mut self, top_p: f32) -> Self {
        self.top_p = Some(top_p);
        self
    }

    /// Set top_k (orchard, some cloud backends).
    pub fn with_top_k(mut self, top_k: i32) -> Self {
        self.top_k = Some(top_k);
        self
    }

    /// Set stop sequences.
    pub fn with_stop_sequences(mut self, stop_sequences: Vec<String>) -> Self {
        self.stop_sequences = Some(stop_sequences);
        self
    }

    /// Set core tools.
    pub fn with_core_tools(mut self, tools: Vec<Tool>) -> Self {
        self.core_tools = Some(tools);
        self.active_tools = None;
        self
    }

    /// Set active tools.
    pub fn with_active_tools(mut self, tools: Vec<Tool>) -> Self {
        self.active_tools = Some(tools);
        self
    }

    /// Set tool choice.
    pub fn with_tool_choice(mut self, tool_choice: ToolChoice) -> Self {
        self.tool_choice = Some(tool_choice);
        self
    }

    /// Set response format (JSON schema).
    pub fn with_response_format(mut self, schema: Value) -> Self {
        self.response_format = Some(schema);
        self
    }

    /// Enable reasoning mode (orchard).
    pub fn with_reasoning(mut self, enabled: bool) -> Self {
        self.reasoning = Some(enabled);
        self
    }

    /// Set reasoning effort (orchard).
    pub fn with_reasoning_effort(mut self, effort: impl Into<String>) -> Self {
        self.reasoning_effort = Some(effort.into());
        self
    }

    /// Set seed for reproducibility (orchard).
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Set number of candidates (orchard).
    pub fn with_n(mut self, n: i32) -> Self {
        self.n = Some(n);
        self
    }

    /// Set frequency penalty.
    pub fn with_frequency_penalty(mut self, penalty: f64) -> Self {
        self.frequency_penalty = Some(penalty);
        self
    }

    /// Set presence penalty.
    pub fn with_presence_penalty(mut self, penalty: f64) -> Self {
        self.presence_penalty = Some(penalty);
        self
    }

    /// Set logit bias.
    pub fn with_logit_bias(mut self, bias: HashMap<i32, f64>) -> Self {
        self.logit_bias = Some(bias);
        self
    }

    /// True when the caller placed its own prompt-cache marks; such a caller owns placement.
    pub fn carries_cache_marks(&self) -> bool {
        self.messages.iter().flat_map(|m| &m.content).any(|block| {
            matches!(
                block,
                ContentBlock::Text {
                    cache_control: Some(_),
                    ..
                } | ContentBlock::ToolResult {
                    cache_control: Some(_),
                    ..
                }
            )
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolChoice {
    Auto,
    Required,
    None,
    Tool { name: String },
}
