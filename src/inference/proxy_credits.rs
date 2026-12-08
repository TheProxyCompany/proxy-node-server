//! Address-bound paid inference. The desktop signs requests; only the service
//! resolves Stripe customers and holds the gateway credential.
#![allow(unused_imports)]
use crate::mesh_sync::host::{MeshDbHost as _, MeshPoolHost as _};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use super::cloud::{chat_completions, generate_content, messages, openai_compatible, responses};
use super::remote_orchard::{RemoteOrchardContext, canonical_payload};
use super::{ApiFormat, InferenceError, InferenceRequest, InferenceStream, ModelId};

pub const MODEL_PREFIX: &str = "proxy-credits:";
const ORIGIN: &str = "https://api.theproxycompany.com";
const PATH: &str = "/v1/chat/completions";
const COMPACT_PATH: &str = "/v1/responses/compact";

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
            && trimmed[trimmed.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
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
    super::routing_types::is_local_provider(provider)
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
    let stripped = strip_openrouter_tier_suffix(
        value
            .trim()
            .strip_prefix(MODEL_PREFIX)
            .unwrap_or(value.trim()),
    );
    let slug = stripped
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Keep in sync with ALLOWED_ASTRA_ON_PROXY_CREDITS_RE in proxy-web-services credits/pricing.ts.
    const CREDITS_ALLOWED_ASTRA: &[&str] = &["gpt-6.2-astra", "gpt-6-2-astra"];
    if CREDITS_ALLOWED_ASTRA.contains(&slug.as_str()) {
        return false;
    }
    slug.starts_with("claude-fable")
        || (slug.starts_with("gpt-") && (slug.ends_with("-astra") || slug.contains("-astra-")))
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
    model.proxy_credits_model = canonical.map(|canonical| super::types::ProxyCreditsModelHint {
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
                model.proxy_credits_model = Some(super::types::ProxyCreditsModelHint {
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
                model.proxy_credits_model = Some(super::types::ProxyCreditsModelHint {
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

pub struct ProxyCreditsSigner {
    identity: crate::device_identity::DeviceIdentityHandle,
    origin: String,
    username: String,
    device_id: String,
}

impl ProxyCreditsSigner {
    pub async fn post_json(
        &self,
        http: &Client,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
    ) -> Result<reqwest::Response, InferenceError> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let body = serde_json::to_vec(payload)?;
        send_signed_response(
            http,
            &self.identity,
            &self.origin,
            reqwest::Method::POST,
            path_and_query,
            Some("application/json"),
            extra_headers,
            &self.username,
            &self.device_id,
            &request_id,
            body,
        )
        .await
    }
}

fn chat_completions_request_body(request: &InferenceRequest) -> Result<Value, InferenceError> {
    if request.n.is_some_and(|count| count != 1) {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    let mut body = chat_completions::merged_paid_request_body(request)?;
    let fields = serde_json::to_value(request)?;
    for key in [
        "top_k",
        "min_p",
        "repetition_penalty",
        "repetition_context_size",
        "best_of",
        "final_candidates",
    ] {
        if let Some(value) = fields.get(key) {
            body[key] = value.clone();
        }
    }
    if let Some(effort) = request.reasoning_effort.as_deref() {
        body["reasoning_effort"] = json!(effort);
    } else if let Some(reasoning) = request.reasoning {
        body["reasoning_effort"] = json!(if reasoning { "medium" } else { "none" });
    }
    if let Some(format) = request
        .response_format
        .as_ref()
        .filter(|v| !v.is_null() && v.get("type").is_some())
    {
        body["response_format"] = format.clone();
    }
    if let Some(parallel) = request.parallel_tool_calls {
        body["parallel_tool_calls"] = json!(parallel);
    }
    let model = qualified_model(&request.model)?;
    body["model"] = json!(model);
    body["stream"] = json!(true);
    body["stream_options"] = json!({"include_usage": true});
    if body.get("extra_body").is_some() {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits require provider options at the top level; nested extra_body is unsupported".into(),
        ));
    }
    if let Some(count) = body.as_object_mut().unwrap().remove("n")
        && count.as_u64() != Some(1)
    {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    Ok(body)
}

pub fn has_billing_identity(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> bool {
    let Ok(db) = context.pool.get() else {
        return false;
    };
    let legacy_username = match db.stored_proxy_billing_identity() {
        Ok(Some(Some(_))) => return true,
        Ok(Some(None)) | Err(_) => return false,
        Ok(None) => db.tunnel_username(),
    };
    drop(db);
    if !legacy_username.is_some_and(|name| !name.trim().is_empty()) {
        return false;
    }
    mesh_registry_device_id(context).ok().flatten().is_some()
}

pub async fn compact(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    compact_at_origin(context, http, model, input, instructions, ORIGIN).await
}

async fn compact_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    origin: &str,
) -> Result<super::cloud::responses::CompactedWindow, InferenceError> {
    let identity = resolve_billing_identity(context).await?;
    compact_signed(
        http,
        &context.identity,
        origin,
        &identity.username,
        &identity.registry_device_id,
        model,
        input,
        instructions,
    )
    .await
}

pub async fn stream(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    stream_at_origin(context, http, request, ORIGIN).await
}

pub async fn stream_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    mut request: InferenceRequest,
    origin: &str,
) -> Result<InferenceStream, InferenceError> {
    if request.n.is_some_and(|count| count != 1) {
        return Err(InferenceError::InvalidRequest(
            "Proxy Credits streaming supports one completion per request".into(),
        ));
    }
    let qualified = qualified_model(&request.model)?;
    let native_format = paid_api_format(&qualified);
    request.model.name = qualified;
    request.model.api_format = native_format;

    let identity = resolve_billing_identity(context).await?;
    let signer = ProxyCreditsSigner {
        identity: context.identity.clone(),
        origin: origin.to_string(),
        username: identity.username,
        device_id: identity.registry_device_id,
    };

    match native_format {
        ApiFormat::Messages => messages::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::GenerateContent => {
            generate_content::stream_proxy_credits(http, &signer, request).await
        }
        ApiFormat::Responses => responses::stream_proxy_credits(http, &signer, request).await,
        ApiFormat::ChatCompletions => {
            let body = chat_completions_request_body(&request)?;
            let model = body["model"].as_str().unwrap_or_default().to_string();
            let response = signer.post_json(http, PATH, &[], &body).await?;
            let status = response.status();
            if !status.is_success() {
                let error_text = response.text().await.unwrap_or_default();
                return Err(openai_compatible::error_from_body(
                    status,
                    error_text,
                    "proxy-credits",
                ));
            }
            Ok(chat_completions::stream_response(response, model).await)
        }
    }
}

fn mesh_registry_device_id(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> Result<Option<String>, InferenceError> {
    let Some(mesh) = context.pool.mesh_context() else {
        return Ok(None);
    };
    let our_key = hex::encode(context.identity.public_key_sec1());
    let candidates = mesh
        .candidates
        .lock()
        .map_err(|_| InferenceError::Internal("mesh candidate lock poisoned".into()))?;
    Ok(candidates
        .iter()
        .find(|candidate| {
            candidate
                .mesh_public_key_hex
                .as_deref()
                .is_some_and(|key| key.eq_ignore_ascii_case(&our_key))
                && !candidate.device_id.trim().is_empty()
        })
        .map(|candidate| candidate.device_id.clone()))
}

async fn resolve_billing_identity(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> Result<crate::mesh_sync::host::ProxyBillingIdentity, InferenceError> {
    let pool = context.pool.clone();
    let (selected, legacy_username) = tokio::task::spawn_blocking(move || {
        let db = pool.get()?;
        let selected = db.stored_proxy_billing_identity()?;
        // A cleared/changed explicit selection must never consult the old tunnel.
        let username = if selected.is_none() {
            Ok::<_, crate::sqlite::SqliteError>(db.tunnel_username())?
        } else {
            None
        };
        Ok::<_, crate::sqlite::SqliteError>((selected, username))
    })
    .await
    .map_err(|error| InferenceError::Internal(error.to_string()))?
    .map_err(|error| InferenceError::InvalidRequest(error.to_string()))?;
    if let Some(selected) = selected {
        return selected.ok_or_else(setup_required);
    }
    let username = legacy_username
        .map(|name| name.trim().to_lowercase())
        .filter(|name| !name.is_empty())
        .ok_or_else(setup_required)?;
    let registry_device_id = mesh_registry_device_id(context)?.ok_or_else(setup_required)?;
    Ok(crate::mesh_sync::host::ProxyBillingIdentity {
        username,
        registry_device_id,
    })
}

fn setup_required() -> InferenceError {
    InferenceError::InvalidRequest("Proxy Credits require address-linked billing setup".to_string())
}

#[path = "proxy_credits_http.rs"]
pub mod http_transport;
pub use http_transport::request_raw;
#[cfg(test)]
pub use http_transport::request_raw_at_origin;
#[cfg(test)]
use http_transport::stream_signed;
use http_transport::{compact_signed, send_signed_response};

#[path = "proxy_credits_live.rs"]
pub mod live;
#[cfg(test)]
use live::LIVE_SESSIONS_PATH;
#[cfg(test)]
pub use live::live_session_websocket_request_at_origin;
pub use live::{
    is_proxy_credits_live_endpoint, live_session_websocket_request,
    live_session_websocket_request_for_endpoint,
};
