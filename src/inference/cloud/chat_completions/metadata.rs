use crate::inference::InferenceRequest;
use serde_json::Value;

fn model_slug(model: &str) -> String {
    let lower = model.trim().trim_start_matches('~').to_ascii_lowercase();
    lower
        .strip_prefix("proxy-credits:")
        .unwrap_or(&lower)
        .trim_start_matches('~')
        .to_owned()
}

pub fn is_gemini_model(model: &str) -> bool {
    let model = model_slug(model);
    if model.starts_with("google/") || model.starts_with("gemini/") {
        return true;
    }
    let slug = model.strip_prefix("models/").unwrap_or(&model);
    slug.starts_with("gemini-")
}

fn model_matches(request: &InferenceRequest, matches: fn(&str) -> bool) -> bool {
    matches(&request.model.name)
        || request
            .model
            .proxy_credits_model
            .as_ref()
            .is_some_and(|paid| matches(&paid.api_model_id) || matches(&paid.stripe_model_id))
}

pub fn targets_gemini(request: &InferenceRequest) -> bool {
    request.model.api_format == crate::inference::ApiFormat::GenerateContent
        || request
            .model
            .auth_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("google") || p.eq_ignore_ascii_case("gemini"))
        || model_matches(request, is_gemini_model)
}

pub(super) fn targets_xai(request: &InferenceRequest) -> bool {
    if request
        .model
        .endpoint
        .as_deref()
        .and_then(|s| reqwest::Url::parse(s).ok())
        .is_some_and(|u| u.host_str() == Some("api.x.ai"))
    {
        return true;
    }
    if let Some(provider) = request
        .model
        .auth_provider
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        && !provider.eq_ignore_ascii_case("proxy-credits")
    {
        return provider.eq_ignore_ascii_case("xai") || provider.eq_ignore_ascii_case("x-ai");
    }
    model_matches(request, |model| {
        let slug = model_slug(model);
        slug.starts_with("grok-") || slug.starts_with("x-ai/") || slug.starts_with("xai/")
    })
}

pub(crate) fn valid_thought_signature_str(s: &str) -> Option<&str> {
    (!s.trim().is_empty() && s.len() <= 131_072).then_some(s)
}

pub fn valid_thought_signature(value: &Value) -> Option<&str> {
    value.as_str().and_then(valid_thought_signature_str)
}

pub(crate) fn signature(call: &Value) -> Option<&str> {
    [
        &call["extra_content"]["google"]["thought_signature"],
        &call["extra_content"]["google"]["thoughtSignature"],
        &call["metadata"]["thoughtSignature"],
        &call["metadata"]["google"]["thought_signature"],
        &call["metadata"]["google"]["thoughtSignature"],
        &call["metadata"]["thought_signature"],
        &call["provider_metadata"]["thoughtSignature"],
        &call["provider_metadata"]["google"]["thought_signature"],
        &call["provider_metadata"]["google"]["thoughtSignature"],
        &call["provider_metadata"]["thought_signature"],
        &call["thoughtSignature"],
        &call["thought_signature"],
        &call["google"]["thought_signature"],
        &call["google"]["thoughtSignature"],
    ]
    .into_iter()
    .find_map(valid_thought_signature)
}

pub fn google_tool_metadata(call: &Value) -> Option<Value> {
    signature(call).map(|s| serde_json::json!({"thoughtSignature": s}))
}

pub(crate) fn message_google_metadata(
    metadata: Option<&Value>,
    provider_metadata: Option<&Value>,
    google: Option<&Value>,
    thought_signature_camel: Option<&Value>,
    thought_signature: Option<&Value>,
) -> Option<Value> {
    fn from_container(c: Option<&Value>) -> Option<&str> {
        let c = c?;
        [
            &c["thoughtSignature"],
            &c["google"]["thought_signature"],
            &c["google"]["thoughtSignature"],
            &c["thought_signature"],
        ]
        .into_iter()
        .find_map(valid_thought_signature)
    }
    from_container(metadata)
        .or_else(|| from_container(provider_metadata))
        .or_else(|| thought_signature_camel.and_then(valid_thought_signature))
        .or_else(|| thought_signature.and_then(valid_thought_signature))
        .or_else(|| {
            let g = google?;
            [&g["thought_signature"], &g["thoughtSignature"]]
                .into_iter()
                .find_map(valid_thought_signature)
        })
        .map(|s| serde_json::json!({"thoughtSignature": s}))
}

pub(crate) fn google_extra_content(metadata: Option<&Value>) -> Option<Value> {
    metadata
        .and_then(signature)
        .map(|s| serde_json::json!({"google": {"thought_signature": s}}))
}

pub fn google_tool_extra_content(model: &str, metadata: Option<&Value>) -> Option<Value> {
    is_gemini_model(model)
        .then(|| google_extra_content(metadata))
        .flatten()
}
