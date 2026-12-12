//! Model catalog qualification and format selection for Proxy Credits.

use super::MODEL_PREFIX;
use crate::inference::{ApiFormat, InferenceError, ModelId, types};

fn catalog_provider_prefix(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "openai" => Some("openai"),
        "anthropic" => Some("anthropic"),
        "google" | "gemini" => Some("google"),
        "xai" | "x-ai" => Some("xai"),
        "fireworks" => Some("fireworks"),
        "deepseek" => Some("deepseek"),
        "moonshot" | "moonshotai" => Some("moonshotai"),
        "minimax" => Some("minimax"),
        "zai" | "z-ai" => Some("z-ai"),
        "mistral" => Some("mistral"),
        "together" => Some("together"),
        "deepinfra" => Some("deepinfra"),
        "prime-intellect" => Some("prime-intellect"),
        "thinkingmachines" | "thinking-machines" => Some("thinkingmachines"),
        "meta" => Some("meta"),
        "meta-llama" => Some("meta-llama"),
        "poolside" => Some("poolside"),
        "ricursive" | "ricursiveai" => Some("ricursive"),
        "nvidia" => Some("nvidia"),
        "qwen" | "alibaba" => Some("qwen"),
        "xiaomi" => Some("xiaomi"),
        "arcee" | "arcee-ai" => Some("arcee-ai"),
        "liquid" => Some("liquid"),
        "cohere" => Some("cohere"),
        "fal" | "fal-ai" => Some("fal-ai"),
        "runway" => Some("runway"),
        "elevenlabs" | "eleven-labs" => Some("elevenlabs"),
        "bfl" | "black-forest-labs" => Some("black-forest-labs"),
        "luma" => Some("luma"),
        _ => None,
    }
}

pub fn strip_openrouter_tier_suffix(value: &str) -> &str {
    let trimmed = value.trim();
    for suffix in [":free", ":extended"] {
        if trimmed.len() > suffix.len()
            && trimmed
                .get(trimmed.len() - suffix.len()..)
                .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
        {
            return &trimmed[..trimmed.len() - suffix.len()];
        }
    }
    trimmed
}

pub fn bypasses_proxy_credits_first(model: &ModelId) -> bool {
    model
        .auth_provider
        .as_deref()
        .is_some_and(is_local_auth_provider)
        || (model.auth_provider.is_none()
            && model.endpoint.is_some()
            && model.fallback_route.is_none())
}

pub fn is_local_auth_provider(provider: &str) -> bool {
    crate::inference::routing_types::is_local_provider(provider)
}

fn is_local_model_path(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
        || trimmed.contains('\\')
        || lower.ends_with(".gguf")
        || lower.ends_with(".safetensors")
        || lower.ends_with(".mlx")
}

fn is_dated_claude_snapshot(value: &str) -> bool {
    let slug = value.rsplit('/').next().unwrap_or(value);
    slug.starts_with("claude-")
        && slug
            .rsplit(['-', '@'])
            .next()
            .is_some_and(|suffix| suffix.len() == 8 && suffix.bytes().all(|c| c.is_ascii_digit()))
}

fn is_bare_model_version_slug(value: &str) -> bool {
    !value.is_empty()
        && !is_local_model_path(value)
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub fn is_excluded_from_proxy_credits(value: &str) -> bool {
    use std::sync::LazyLock;
    static ALLOWED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^gpt-6[.p-][23]-astra$").unwrap());
    static EXCLUDED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^(?:gpt-[-._a-z0-9]*-astra|claude-fable)[-._a-z0-9]*$").unwrap()
    });
    let trimmed = value.trim();
    let unprefixed = trimmed
        .get(..MODEL_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(MODEL_PREFIX))
        .map_or(trimmed, |_| &trimmed[MODEL_PREFIX.len()..]);
    let slug = strip_openrouter_tier_suffix(unprefixed)
        .rsplit(['/', ':'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    !ALLOWED.is_match(&slug) && EXCLUDED.is_match(&slug)
}

fn ensure_allowed_on_proxy_credits(raw: &str, qualified: &str) -> Result<String, InferenceError> {
    if is_excluded_from_proxy_credits(raw) || is_excluded_from_proxy_credits(qualified) {
        return Err(InferenceError::InvalidRequest(format!(
            "Model '{raw}' requires your own native subscription or dedicated provider API key and is not offered on Proxy Credits"
        )));
    }
    Ok(qualified.to_string())
}

/// Provider qualification is explicit and independent of any supplier API key.
/// The service checks the exact model against its live Proxy Credits catalog.
pub fn qualified_model(model: &ModelId) -> Result<String, InferenceError> {
    if model
        .auth_provider
        .as_deref()
        .is_some_and(is_local_auth_provider)
    {
        return Err(InferenceError::InvalidRequest(format!(
            "Local model '{}' cannot be routed through Proxy Credits",
            model.name
        )));
    }
    let raw_name = model
        .name
        .trim()
        .strip_prefix(MODEL_PREFIX)
        .unwrap_or(model.name.trim());
    if is_local_model_path(raw_name) {
        return Err(InferenceError::InvalidRequest(format!(
            "Model '{}' has no Proxy Credits model mapping",
            model.name
        )));
    }
    if is_excluded_from_proxy_credits(raw_name) {
        return ensure_allowed_on_proxy_credits(&model.name, raw_name);
    }
    if let Some(hint) = model
        .proxy_credits_model
        .as_ref()
        .filter(|hint| hint.api_model_id == raw_name)
    {
        let hinted = strip_openrouter_tier_suffix(&hint.stripe_model_id);
        if is_qualified_cloud_model(hinted)
            || is_qualified_fal_model(hinted)
            || (is_bare_model_version_slug(hinted) && !is_dated_claude_snapshot(hinted))
        {
            return ensure_allowed_on_proxy_credits(&model.name, hinted);
        }
    }
    let name = strip_openrouter_tier_suffix(raw_name);
    if let Some((provider, native)) = name.split_once('/') {
        if is_qualified_cloud_model(name) {
            return ensure_allowed_on_proxy_credits(
                &model.name,
                &canonical_model(provider, native)?,
            );
        }
        if is_qualified_fal_model(name) {
            return ensure_allowed_on_proxy_credits(&model.name, &format!("fal-ai/{native}"));
        }
        return Err(InferenceError::InvalidRequest(format!(
            "Model '{}' has no Proxy Credits model mapping",
            model.name
        )));
    }
    if is_dated_claude_snapshot(name) {
        return canonical_model("anthropic", name);
    }
    let lower_name = name.to_ascii_lowercase();
    let provider = model
        .auth_provider
        .as_deref()
        .and_then(catalog_provider_prefix)
        .or_else(|| {
            if lower_name.starts_with("gpt-")
                || lower_name == "o1"
                || lower_name.starts_with("o1-")
                || lower_name.starts_with("o3")
                || lower_name.starts_with("o4")
                || lower_name.starts_with("dall-e-")
                || lower_name.starts_with("tts-")
                || lower_name.starts_with("whisper-")
                || lower_name == "sora"
                || lower_name.starts_with("sora-")
            {
                Some("openai")
            } else if lower_name.starts_with("claude-") {
                Some("anthropic")
            } else if lower_name.starts_with("gemini-")
                || lower_name.starts_with("imagen-")
                || lower_name.starts_with("veo-")
                || lower_name.starts_with("chirp-")
            {
                Some("google")
            } else if lower_name.starts_with("grok-") {
                Some("xai")
            } else if lower_name.starts_with("flux-kontext-") {
                Some("fireworks")
            } else if lower_name.starts_with("gen3a_")
                || lower_name.starts_with("gen4_")
                || lower_name.starts_with("gen4.")
            {
                Some("runway")
            } else if lower_name.starts_with("eleven_") || lower_name.starts_with("scribe_") {
                Some("elevenlabs")
            } else if lower_name.starts_with("deepseek-") {
                Some("deepseek")
            } else if lower_name.starts_with("kimi-") {
                Some("moonshotai")
            } else if lower_name.starts_with("minimax-") {
                Some("minimax")
            } else if lower_name.starts_with("glm-") {
                Some("z-ai")
            } else if lower_name.starts_with("mistral-") {
                Some("mistral")
            } else {
                None
            }
        });
    if let Some(provider) = provider {
        return ensure_allowed_on_proxy_credits(&model.name, &canonical_model(provider, name)?);
    }
    if model.auth_provider.as_deref().is_some_and(|auth| {
        matches!(
            auth.trim().to_ascii_lowercase().as_str(),
            "registry" | "prime-intellect" | "openrouter" | "proxy-credits"
        )
    }) && is_bare_model_version_slug(name)
    {
        return ensure_allowed_on_proxy_credits(&model.name, name);
    }
    Err(InferenceError::InvalidRequest(format!(
        "Model '{}' has no Proxy Credits model mapping",
        model.name
    )))
}

// Exact spelling differences verified against Stripe's September 18, 2026
// gateway catalog. Do not infer aliases by replacing arbitrary hyphens, dates,
// or preview suffixes: those can identify different model snapshots.
const ANTHROPIC_MODEL_ALIASES: &[(&str, &str)] = &[
    ("claude-haiku-4-5", "claude-haiku-4.5"),
    ("claude-opus-4-5", "claude-opus-4.5"),
    ("claude-opus-4-6", "claude-opus-4.6"),
    ("claude-opus-4-7", "claude-opus-4.7"),
    ("claude-opus-4-8", "claude-opus-4.8"),
    ("claude-sonnet-4-5", "claude-sonnet-4.5"),
    ("claude-sonnet-4-6", "claude-sonnet-4.6"),
];

fn canonical_model(provider: &str, native: &str) -> Result<String, InferenceError> {
    let native = if provider == "anthropic" {
        // Stripe's catalog does not currently publish dated Claude snapshots.
        // Fail before dispatch instead of silently dropping the requested date.
        let dated = native
            .rsplit(['-', '@'])
            .next()
            .is_some_and(|suffix| suffix.len() == 8 && suffix.bytes().all(|c| c.is_ascii_digit()));
        if native.starts_with("claude-") && dated {
            return Err(InferenceError::InvalidRequest(format!(
                "Dated Claude model '{native}' has no verified Proxy Credits model mapping; \
                 its pinned snapshot cannot be replaced automatically. Select an exact supported Proxy Credits model ID."
            )));
        }
        ANTHROPIC_MODEL_ALIASES
            .iter()
            .find_map(|(alias, canonical)| (*alias == native).then_some(*canonical))
            .unwrap_or(native)
    } else {
        native
    };
    Ok(format!("{provider}/{native}"))
}

fn is_qualified_cloud_model(value: &str) -> bool {
    if is_local_model_path(value) {
        return false;
    }
    let mut segments = value.split('/');
    let valid_segment = |part: &str| {
        !part.is_empty()
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'@')
            })
    };
    matches!((segments.next(), segments.next(), segments.next()),
        (Some(provider), Some(model), None) if valid_segment(provider) && valid_segment(model))
}

fn is_qualified_fal_model(value: &str) -> bool {
    if is_local_model_path(value) {
        return false;
    }
    let Some((provider, rest)) = value.split_once('/') else {
        return false;
    };
    if !provider.eq_ignore_ascii_case("fal-ai") || rest.is_empty() {
        return false;
    }
    rest.split('/').all(|part| {
        !part.is_empty()
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    })
}

/// Retain the user's logical selection only for verified registry/API pairs.
/// A custom backend override never calls this helper. The provider name stays
/// untouched for BYOK; raw dated/preview API ids do not acquire this provenance.
pub fn with_registry_selection(mut model: ModelId, logical_id: &str, provider: &str) -> ModelId {
    let canonical = match (logical_id, provider, model.name.as_str()) {
        ("claude-haiku-4-5", "anthropic", "claude-haiku-4-5-20251001") => {
            Some("anthropic/claude-haiku-4.5")
        }
        ("claude-opus-4-5", "anthropic", "claude-opus-4-5-20251101") => {
            Some("anthropic/claude-opus-4.5")
        }
        ("claude-sonnet-4-5", "anthropic", "claude-sonnet-4-5-20250929") => {
            Some("anthropic/claude-sonnet-4.5")
        }
        ("gemini-3-flash", "google" | "gemini", "gemini-3-flash-preview") => {
            Some("google/gemini-3-flash")
        }
        ("gemini-3-flash", "openrouter", "google/gemini-3-flash-preview") => {
            Some("google/gemini-3-flash")
        }
        _ => None,
    };
    model.proxy_credits_model = canonical.map(|canonical| types::ProxyCreditsModelHint {
        api_model_id: model.name.clone(),
        stripe_model_id: canonical.to_string(),
    });
    model
}

/// Called only after resolving a logical registry selection, never for an
/// explicit backend override. The supplier API ID and BYOK route stay intact.
pub fn with_registry_openrouter_selection(
    model: ModelId,
    logical_id: &str,
    provider: &str,
    openrouter_id: Option<&str>,
) -> ModelId {
    if is_local_auth_provider(provider)
        || model
            .auth_provider
            .as_deref()
            .is_some_and(is_local_auth_provider)
    {
        return model;
    }
    let mut model = with_registry_selection(model, logical_id, provider);
    if model.proxy_credits_model.is_none() {
        if let Some(raw_or_id) = openrouter_id.map(str::trim).filter(|id| !id.is_empty()) {
            let stripped = strip_openrouter_tier_suffix(raw_or_id);
            if is_qualified_cloud_model(stripped)
                && !is_excluded_from_proxy_credits(stripped)
                && !is_excluded_from_proxy_credits(logical_id)
            {
                model.proxy_credits_model = Some(types::ProxyCreditsModelHint {
                    api_model_id: model.name.clone(),
                    stripe_model_id: stripped.to_string(),
                });
            }
        } else {
            let logical = strip_openrouter_tier_suffix(logical_id.trim());
            let candidate = if let Some(prefix) = catalog_provider_prefix(provider) {
                canonical_model(prefix, logical).ok()
            } else {
                is_bare_model_version_slug(logical).then(|| logical.to_string())
            };
            if let Some(stripe_model_id) = candidate.filter(|id| {
                (is_qualified_cloud_model(id) || is_bare_model_version_slug(id))
                    && !is_dated_claude_snapshot(id)
                    && !is_excluded_from_proxy_credits(id)
                    && !is_excluded_from_proxy_credits(logical)
            }) {
                model.proxy_credits_model = Some(types::ProxyCreditsModelHint {
                    api_model_id: model.name.clone(),
                    stripe_model_id,
                });
            }
        }
    }
    model
}

pub fn can_route_via_proxy_credits_flag(
    has_proxy_credits_available: bool,
    model: &ModelId,
) -> bool {
    has_proxy_credits_available && !bypasses_proxy_credits_first(model) && paid_model(model).is_ok()
}

pub fn paid_api_format(qualified_name: &str) -> ApiFormat {
    let unprefixed = qualified_name
        .trim()
        .strip_prefix(MODEL_PREFIX)
        .unwrap_or(qualified_name.trim());
    let lower = unprefixed.to_ascii_lowercase();
    if lower.starts_with("anthropic/") || lower.starts_with("claude-") {
        return ApiFormat::Messages;
    }
    if let Some(slug) = lower
        .strip_prefix("google/")
        .or_else(|| lower.strip_prefix("gemini/"))
    {
        if slug
            .strip_prefix("models/")
            .unwrap_or(slug)
            .starts_with("gemini-")
        {
            return ApiFormat::GenerateContent;
        }
    } else if lower
        .strip_prefix("models/")
        .unwrap_or(&lower)
        .starts_with("gemini-")
    {
        return ApiFormat::GenerateContent;
    }
    if let Some(slug) = lower.strip_prefix("openai/")
        && !slug.starts_with("gpt-oss")
    {
        return ApiFormat::Responses;
    }
    ApiFormat::ChatCompletions
}

pub fn paid_model(model: &ModelId) -> Result<ModelId, InferenceError> {
    let mut paid = model.clone();
    let qualified = qualified_model(model)?;
    paid.api_format = paid_api_format(&qualified);
    paid.name = qualified;
    paid.proxy_credits_model = None;
    paid.auth_provider = Some("proxy-credits".to_string());
    paid.endpoint = None;
    paid.fallback_route = None;
    Ok(paid)
}

#[cfg(test)]
mod gpt_6_3_astra_tests {
    use super::is_excluded_from_proxy_credits;

    #[test]
    fn allows_gpt_6_2_and_6_3_astra_on_proxy_credits() {
        assert!(!is_excluded_from_proxy_credits("gpt-6.2-astra"));
        assert!(!is_excluded_from_proxy_credits(
            "proxy-credits:openai/gpt-6.2-astra"
        ));
        assert!(!is_excluded_from_proxy_credits("gpt-6.3-astra"));
        assert!(!is_excluded_from_proxy_credits("gpt-6-3-astra"));
        assert!(!is_excluded_from_proxy_credits(
            "proxy-credits:openai/gpt-6.3-astra"
        ));
        assert!(is_excluded_from_proxy_credits("gpt-6-astra"));
        assert!(is_excluded_from_proxy_credits("gpt-6.3-astra-pro"));
        assert!(is_excluded_from_proxy_credits("claude-fable-5-2"));
    }
}
