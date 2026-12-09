use std::sync::Arc;

use reqwest::{Client, StatusCode};
use serde_json::Value;

use crate::inference::{CredentialStore, InferenceError};

const API_BASE: &str = "https://api.openai.com";
const INSUFFICIENT_QUOTA: &str = "insufficient_quota";

pub(super) fn resolve_api_key(
    credentials: &Arc<dyn CredentialStore>,
    credential_provider: Option<&str>,
) -> Result<Option<String>, InferenceError> {
    match credential_provider {
        None => Ok(None),
        Some(provider) if crate::inference::proxy_credits::is_local_auth_provider(provider) => {
            Ok(credentials.get(provider))
        }
        Some(provider) => credentials
            .get(provider)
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
    let models_url = api_url(base_url, "models");
    let mut request_builder = http.get(&models_url);
    if let Some(api_key) = api_key {
        request_builder = request_builder.header("Authorization", format!("Bearer {api_key}"));
    }
    let response = request_builder.send().await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(error_from_body(
            status,
            error_text,
            credential_provider.unwrap_or("openai-compatible"),
        ));
    }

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

pub(super) fn api_url(base_url: Option<&str>, path: &str) -> String {
    format!("{}/{}", api_base(base_url.unwrap_or(API_BASE)), path)
}

/// Base URL every OpenAI-compatible path hangs from: a bare host gets `/v1`.
pub fn api_base(base_url: &str) -> String {
    let base = base_url.trim_end_matches('/');
    let after_scheme = base.split_once("://").map(|(_, rest)| rest).unwrap_or(base);
    if after_scheme.contains('/') {
        base.to_string()
    } else {
        format!("{base}/v1")
    }
}

pub fn error_from_body(status: StatusCode, error_text: String, provider: &str) -> InferenceError {
    let (error_code, error_message) = parse_error_code_and_message(&error_text);
    if status.as_u16() == 429 {
        let quota_message = error_message.as_deref().unwrap_or(error_text.as_str());
        if error_code.as_deref() == Some(INSUFFICIENT_QUOTA)
            || has_quota_or_billing_message(quota_message)
        {
            return InferenceError::InsufficientQuota {
                provider: provider.to_string(),
                message: error_message.unwrap_or_else(|| error_text.clone()),
            };
        }
        return InferenceError::RateLimited {
            message: error_message.unwrap_or(error_text),
        };
    }
    if status.as_u16() == 403 {
        let quota_message = error_message.as_deref().unwrap_or(error_text.as_str());
        if error_code.as_deref() == Some(INSUFFICIENT_QUOTA)
            || has_quota_or_billing_message(quota_message)
        {
            return InferenceError::InsufficientQuota {
                provider: provider.to_string(),
                message: error_message.unwrap_or_else(|| error_text.clone()),
            };
        }
    }
    InferenceError::api_error_from_body(status.as_u16(), error_text)
}

fn parse_error_code_and_message(error_text: &str) -> (Option<String>, Option<String>) {
    let Ok(body) = serde_json::from_str::<Value>(error_text) else {
        return (None, None);
    };
    let code = body
        .get("error")
        .and_then(|err| {
            err.get("code")
                .and_then(|value| value.as_str())
                .or_else(|| err.get("type").and_then(|value| value.as_str()))
        })
        .or_else(|| body.get("code").and_then(|value| value.as_str()))
        .or_else(|| body.get("type").and_then(|value| value.as_str()))
        .map(|value| value.to_string());
    let message = body
        .get("error")
        .and_then(|err| err.get("message"))
        .and_then(|value| value.as_str())
        .or_else(|| body.get("message").and_then(|value| value.as_str()))
        .or_else(|| body.get("error").and_then(|value| value.as_str()))
        .map(|value| value.to_string());
    (code, message)
}

fn has_quota_or_billing_message(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("quota") || message.contains("billing") || message.contains("credit")
}
