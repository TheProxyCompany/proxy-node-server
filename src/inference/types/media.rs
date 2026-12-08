#![allow(unused_imports)]
use super::*;

pub const OMITTED_VIDEO_NOTICE: &str =
    "[Attached video omitted: this model route does not support inline video input.]";

/// Parse a `data:[<mediatype>][;base64],<data>` URI into `(Option<media_type>, payload)`.
pub fn parse_data_uri(input: &str) -> Option<(Option<&str>, &str)> {
    let trimmed = input.trim();
    if !trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"))
    {
        return None;
    }
    let rest = &trimmed[5..];
    let (header, payload) = rest.split_once(',')?;
    let first_segment = header.split(';').next().unwrap_or("").trim();
    let media_type = if first_segment.is_empty() || first_segment.eq_ignore_ascii_case("base64") {
        None
    } else {
        Some(first_segment)
    };
    Some((media_type, payload))
}

/// Decode base64 that may include a `data:...;base64,` prefix, embedded whitespace/newlines,
/// URL-safe characters (`-`/`_`), or missing `=` padding.
pub fn decode_flexible_base64(input: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

    let payload = parse_data_uri(input).map(|(_, b64)| b64).unwrap_or(input);
    let cleaned: String = payload
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let unpadded = cleaned.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| STANDARD.decode(&cleaned))
        .ok()
}

/// Sniff standard image, video, and document MIME types from magic bytes.
pub fn sniff_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF8") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Some("video/x-msvideo");
    }
    if bytes.starts_with(b"\x1A\x45\xDF\xA3") {
        return Some("video/webm");
    }
    if bytes.starts_with(b"%PDF") {
        return Some("application/pdf");
    }

    let ftyp_brand = if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        Some(&bytes[8..12])
    } else if bytes.len() >= 8 && &bytes[0..4] == b"ftyp" {
        Some(&bytes[4..usize::min(bytes.len(), 8)])
    } else {
        None
    };
    if let Some(brand) = ftyp_brand {
        if brand == b"qt  " || brand.starts_with(b"qt") {
            return Some("video/quicktime");
        }
        if brand.starts_with(b"heic")
            || brand.starts_with(b"heix")
            || brand.starts_with(b"hevc")
            || brand.starts_with(b"hevx")
        {
            return Some("image/heic");
        }
        if brand.starts_with(b"mif1") || brand.starts_with(b"msf1") {
            return Some("image/heif");
        }
        if brand.starts_with(b"mp4")
            || brand.starts_with(b"isom")
            || brand.starts_with(b"iso")
            || brand.starts_with(b"avc1")
            || brand.starts_with(b"M4V")
            || brand.starts_with(b"m4v")
            || brand.starts_with(b"mmp4")
            || brand.starts_with(b"dash")
        {
            return Some("video/mp4");
        }
    }

    None
}

/// Map macOS UTIs and common non-standard MIME aliases to standard MIME types.
pub fn map_uti_or_alias_to_mime(raw: &str) -> Option<&'static str> {
    let token = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    match token.as_str() {
        "public.png" => Some("image/png"),
        "public.jpeg" | "public.jpg" | "image/jpg" => Some("image/jpeg"),
        "public.gif" => Some("image/gif"),
        "public.webp" | "org.webmproject.webp" => Some("image/webp"),
        "public.svg-image" => Some("image/svg+xml"),
        "public.heic" => Some("image/heic"),
        "public.heif" => Some("image/heif"),
        "public.mpeg-4" | "public.mp4" => Some("video/mp4"),
        "com.apple.quicktime-movie" | "public.movie" => Some("video/quicktime"),
        "org.webmproject.webm" | "public.webm" => Some("video/webm"),
        "com.apple.m4v-video" | "public.m4v" | "video/m4v" => Some("video/x-m4v"),
        "public.mpeg" => Some("video/mpeg"),
        "public.avi" => Some("video/x-msvideo"),
        "com.adobe.pdf" | "public.pdf" => Some("application/pdf"),
        _ => None,
    }
}

/// Whether `media_type` is absent, generic (`application/octet-stream`), or a macOS UTI.
pub fn is_missing_or_generic_media_type(media_type: Option<&str>) -> bool {
    let Some(raw) = media_type else {
        return true;
    };
    let token = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    token.is_empty()
        || matches!(
            token.as_str(),
            "application/octet-stream"
                | "binary/octet-stream"
                | "application/x-empty"
                | "public.data"
                | "public.item"
                | "public.content"
        )
        || !token.contains('/')
}

/// Infer a MIME type from a file path or URL extension.
pub fn media_type_from_path_or_url(path_or_url: &str) -> Option<&'static str> {
    let clean = path_or_url.split(['?', '#']).next().unwrap_or(path_or_url);
    let last_segment = clean.rsplit('/').next().unwrap_or(clean);
    let (_, ext) = last_segment.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "heic" => Some("image/heic"),
        "heif" => Some("image/heif"),
        "mp4" => Some("video/mp4"),
        "mov" | "qt" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        "m4v" => Some("video/x-m4v"),
        "mpeg" | "mpg" => Some("video/mpeg"),
        "avi" => Some("video/x-msvideo"),
        "pdf" => Some("application/pdf"),
        _ => None,
    }
}

/// Resolve a media type from optional declared MIME/UTI, optional filename/URL, and optional raw bytes.
pub fn resolve_media_type(
    media_type: Option<&str>,
    filename: Option<&str>,
    bytes: Option<&[u8]>,
) -> String {
    if !is_missing_or_generic_media_type(media_type) {
        let raw = media_type.unwrap_or_default();
        if let Some(mapped) = map_uti_or_alias_to_mime(raw) {
            return mapped.to_string();
        }
        return raw
            .split(';')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
    }

    if let Some(sniffed) = bytes.and_then(sniff_media_type) {
        return sniffed.to_string();
    }
    if let Some(mapped) = media_type.and_then(map_uti_or_alias_to_mime) {
        return mapped.to_string();
    }
    if let Some(from_name) = filename.and_then(media_type_from_path_or_url) {
        return from_name.to_string();
    }
    "image/png".to_string()
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responses_tools: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responses_tool_choice: Option<Value>,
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
    /// Normalize all media sources in place (resolving `data:` URIs, `proxy://content/` URIs,
    /// generic MIME base64, and macOS UTIs) without fetching arbitrary remote URLs.
    pub fn normalize_media_sources(&mut self) {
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
            responses_tools: None,
            responses_tool_choice: None,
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
