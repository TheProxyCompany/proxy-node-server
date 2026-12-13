use std::sync::Arc;

use reqwest::{Client, Response, StatusCode, Url};
use serde::Deserialize;
use serde_json::Value;

use crate::inference::{CredentialStore, InferenceError};

const API_BASE: &str = "https://api.openai.com";
const OPENROUTER: &str = "openrouter";
const OPENROUTER_HOST: &str = "openrouter.ai";

pub(super) fn resolve_api_key(
    credentials: &Arc<dyn CredentialStore>,
    credential_provider: Option<&str>,
) -> Result<Option<String>, InferenceError> {
    let lookup = |provider| {
        credentials
            .get(provider)
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty())
    };
    match credential_provider {
        None => Ok(None),
        Some(provider) if crate::inference::proxy_credits::is_local_auth_provider(provider) => {
            Ok(lookup(provider))
        }
        Some(provider) => lookup(provider)
            .map(Some)
            .ok_or_else(|| InferenceError::NoCredentials(provider.to_string())),
    }
}

/// List available model IDs from an OpenAI-compatible `/v1/models` endpoint.
pub async fn list_models(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<Vec<String>, InferenceError> {
    let api_key = resolve_api_key(credentials, credential_provider)?;
    let provider = credential_provider.unwrap_or("openai-compatible");

    let mut request_builder = http.get(api_url(base_url, credential_provider, "models")?);
    if let Some(api_key) = api_key {
        request_builder = request_builder.bearer_auth(api_key);
    }
    let response = checked_response(request_builder.send().await?, provider).await?;

    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse models response: {e}"))
    })?;

    let models = body["data"]
        .as_array()
        .ok_or_else(|| InferenceError::StreamParse("Missing 'data' array in response".into()))?
        .iter()
        .filter_map(|m| m["id"].as_str().map(str::to_string))
        .collect();

    Ok(models)
}

fn is_openrouter_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host == OPENROUTER_HOST || host.ends_with(".openrouter.ai")
}

fn parse_endpoint(base: &str) -> Result<Url, InferenceError> {
    let base = base.trim();
    if !base.contains("://") && !base.starts_with('/') && !base.contains(['@', '\\']) {
        let inferred = Url::parse(&format!("https://{base}"));
        if let Some(url) = inferred
            .ok()
            .filter(|url| url.domain().is_some_and(is_openrouter_host))
        {
            return Ok(url);
        }
    }
    Url::parse(base).map_err(|error| {
        InferenceError::InvalidRequest(format!("Invalid provider endpoint: {error}"))
    })
}

pub fn is_openrouter_route(base_url: Option<&str>, credential_provider: Option<&str>) -> bool {
    credential_provider
        .and_then(|provider| provider.trim().split('-').next())
        .is_some_and(|family| family.eq_ignore_ascii_case(OPENROUTER))
        || base_url
            .and_then(|base| parse_endpoint(base).ok())
            .is_some_and(|url| url.domain().is_some_and(is_openrouter_host))
}

#[derive(Deserialize)]
struct KeyDetails {
    is_provisioning_key: Option<bool>,
    is_management_key: Option<bool>,
    usage: Option<f64>,
    byok_usage: Option<f64>,
    include_byok_in_limit: Option<bool>,
    limit: Option<f64>,
    limit_reset: Option<String>,
    limit_remaining: Option<f64>,
    effective_budget: Option<KeyBudget>,
}

#[derive(Deserialize)]
struct KeyBudget {
    spend_usd: Option<f64>,
    limit_usd: Option<f64>,
    remaining_usd: Option<f64>,
    scope: Option<String>,
    reset_interval: Option<String>,
}

impl KeyDetails {
    fn lifetime_spend(&self, effective: Option<&KeyBudget>) -> Option<(f64, f64)> {
        let amounts = match effective {
            Some(budget) => budget.spend_usd.zip(budget.limit_usd),
            None => {
                let limit = self.limit?;
                let spent_from_balance = self.limit_remaining.map(|remaining| limit - remaining);
                let spend = if self.include_byok_in_limit == Some(true) {
                    self.usage
                        .zip(self.byok_usage)
                        .map(|(usage, byok)| usage + byok)
                        .or(spent_from_balance)?
                } else {
                    let usage = self.usage?;
                    spent_from_balance.map_or(usage, |spent| usage.max(spent))
                };
                Some((spend, limit))
            }
        };
        amounts.filter(|(spend, limit)| {
            spend.is_finite() && limit.is_finite() && *spend >= 0.0 && *limit >= 0.0
        })
    }
}

pub async fn validate_openrouter_key(
    http: &Client,
    credentials: &Arc<dyn CredentialStore>,
    base_url: Option<&str>,
    credential_provider: Option<&str>,
) -> Result<(), InferenceError> {
    let provider = credential_provider.unwrap_or(OPENROUTER);
    let api_key = resolve_api_key(credentials, credential_provider)?
        .ok_or_else(|| InferenceError::NoCredentials(provider.into()))?;
    let response = http
        .get(api_url(base_url, Some(OPENROUTER), "key")?)
        .bearer_auth(api_key)
        .send()
        .await?;

    let response = checked_response(response, provider).await?;

    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse OpenRouter key response: {e}"))
    })?;
    validate_key_details(&body, provider)
}

fn validate_key_details(body: &Value, provider: &str) -> Result<(), InferenceError> {
    let data = body
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| InferenceError::StreamParse("Missing OpenRouter key details".into()))?;
    const KEY_FIELDS: &[&str] = &[
        "limit_remaining",
        "limit",
        "usage",
        "label",
        "is_free_tier",
        "is_provisioning_key",
        "is_management_key",
        "effective_budget",
    ];
    if !KEY_FIELDS.iter().any(|field| data.contains_key(*field)) {
        return Err(InferenceError::StreamParse(
            "Missing OpenRouter key details".into(),
        ));
    }
    let key = KeyDetails::deserialize(body.get("data").unwrap())?;
    let is_management = key.is_management_key.unwrap_or(false);
    if is_management || key.is_provisioning_key.unwrap_or(false) {
        let kind = if is_management {
            "management"
        } else {
            "provisioning"
        };
        return Err(InferenceError::api_error_from_body(
            403,
            format!("OpenRouter {kind} keys cannot be used for inference"),
        ));
    }
    let exhausted = |remaining: f64| remaining <= 0.0;
    let effective = key
        .effective_budget
        .as_ref()
        .filter(|budget| budget.remaining_usd.is_some_and(exhausted));
    let (reason, reset, lifetime_spend) = match effective {
        Some(budget) if budget.scope.as_deref() != Some("key_limit") => {
            let reason = match budget.scope.as_deref() {
                Some("workspace") => "workspace budget exhausted",
                Some(
                    "workspace_default_member" | "workspace_default_key" | "member" | "api_key",
                ) => "guardrail budget exhausted",
                _ => "budget exhausted",
            };
            (reason, budget.reset_interval.as_deref(), None)
        }
        _ if effective.is_some() || key.limit_remaining.is_some_and(exhausted) => (
            "key limit exceeded",
            effective
                .and_then(|budget| budget.reset_interval.as_deref())
                .or(key.limit_reset.as_deref()),
            Some(key.lifetime_spend(effective)),
        ),
        _ => return Ok(()),
    };
    let balance = match (reset.map(str::trim), lifetime_spend) {
        (Some(reset), _) if !reset.is_empty() => format!("$0.00 remaining; resets {reset}"),
        (_, Some(Some((spend, limit)))) => {
            format!("$0.00 remaining; ${spend:.2} of ${limit:.2} used; does not reset")
        }
        (_, Some(None)) => "$0.00 remaining; does not reset".into(),
        _ => "$0.00 remaining".into(),
    };
    Err(InferenceError::InsufficientQuota {
        provider: provider.into(),
        message: format!("OpenRouter {reason} ({balance})"),
    })
}

pub(super) fn api_url(
    base_url: Option<&str>,
    credential_provider: Option<&str>,
    path: &str,
) -> Result<Url, InferenceError> {
    const ENDPOINTS: &[&str] = &[
        "/responses/compact",
        "/chat/completions",
        "/responses",
        "/messages",
        "/models",
        "/key",
    ];
    let openrouter = is_openrouter_route(base_url, credential_provider);
    let default = if openrouter {
        "https://openrouter.ai/api/v1"
    } else {
        API_BASE
    };
    let mut url = parse_endpoint(base_url.unwrap_or(default))?;
    let raw = url.path().trim_end_matches('/');
    let endpoint = if openrouter {
        let stripped = ENDPOINTS.iter().find_map(|suffix| raw.strip_suffix(suffix));
        let prefix = stripped.unwrap_or(raw);
        if let Some(gateway) = prefix
            .strip_suffix("/api/v1beta")
            .or_else(|| prefix.strip_suffix("/v1beta"))
        {
            format!("{gateway}/api/v1/{path}")
        } else if prefix.ends_with("/api") {
            format!("{prefix}/v1/{path}")
        } else if prefix.is_empty()
            && (raw.is_empty() || url.domain().is_some_and(is_openrouter_host))
        {
            format!("/api/v1/{path}")
        } else {
            format!("{prefix}/{path}")
        }
    } else if raw.is_empty() {
        format!("/v1/{path}")
    } else {
        format!("{raw}/{path}")
    };
    url.set_path(&endpoint);
    url.set_fragment(None);
    Ok(url)
}

pub(super) async fn checked_response(
    response: Response,
    provider: &str,
) -> Result<Response, InferenceError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let openrouter = is_openrouter_route(Some(response.url().as_str()), Some(provider));
    let body = response.text().await.unwrap_or_default();
    Err(classify_error(status, body, provider, openrouter))
}

pub fn error_from_body(status: StatusCode, error_text: String, provider: &str) -> InferenceError {
    classify_error(
        status,
        error_text,
        provider,
        is_openrouter_route(None, Some(provider)),
    )
}

fn classify_error(
    status: StatusCode,
    error_text: String,
    provider: &str,
    openrouter: bool,
) -> InferenceError {
    if !matches!(status.as_u16(), 402 | 403 | 429) {
        return InferenceError::api_error_from_body(status.as_u16(), error_text);
    }
    let body: Value = serde_json::from_str(&error_text).unwrap_or_default();
    let source = body
        .pointer("/error/metadata/limit_source")
        .and_then(Value::as_str)
        .map(|source| source.trim().to_ascii_lowercase());
    let message = body
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| body["message"].as_str())
        .or_else(|| body["error"].as_str())
        .map(str::trim)
        .filter(|msg| !msg.is_empty())
        .unwrap_or(&error_text);
    if source.as_deref() == Some("openrouter_in_flight_budget") {
        return InferenceError::RateLimited {
            message: message.into(),
        };
    }
    let quota_code = [
        "/error/code",
        "/error/type",
        "/error/metadata/provider_code",
        "/code",
        "/type",
    ]
    .iter()
    .any(|path| {
        body.pointer(path)
            .and_then(Value::as_str)
            .is_some_and(|code| InferenceError::sse_status_from_error_type(code) == Some(402))
    });
    let openrouter_throttle = status == StatusCode::TOO_MANY_REQUESTS
        && (openrouter
            || source
                .as_deref()
                .is_some_and(|source| source.starts_with("openrouter_"))
            || body
                .pointer("/error/metadata/error_type")
                .and_then(Value::as_str)
                == Some("rate_limit_exceeded"));
    if status == StatusCode::PAYMENT_REQUIRED
        || quota_code
        || has_quota_or_billing_message(message, openrouter_throttle)
        || matches!(
            source.as_deref(),
            Some(
                "openrouter_key_limit"
                    | "openrouter_credits"
                    | "openrouter_workspace_budget"
                    | "openrouter_guardrail_budget"
            )
        )
    {
        return InferenceError::InsufficientQuota {
            provider: provider.into(),
            message: message.into(),
        };
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return InferenceError::RateLimited {
            message: message.into(),
        };
    }
    InferenceError::api_error_from_body(status.as_u16(), error_text)
}

fn has_quota_or_billing_message(message: &str, throttle: bool) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("key limit exceeded")
        || message.contains("spend limit")
        || message.contains("insufficient credits")
        || message.contains("credits exhausted")
        || message.contains("no credits remaining")
        || message.contains("credit balance is too low")
        || message.contains("exceeded your current quota")
        || message.contains("billing")
        || (!throttle && (message.contains("quota") || message.contains("credit")))
}
