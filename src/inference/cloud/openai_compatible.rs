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
    let provider = credential_provider.unwrap_or("openai-compatible");

    // OpenRouter serves `/api/v1/models` publicly without authenticating the
    // bearer token, so invalid, disabled, or spend-capped keys would otherwise
    // pass provider key validation. Verify the key via `/api/v1/key` first.
    if is_openrouter(base_url, credential_provider)
        && let Some(ref api_key) = api_key
    {
        validate_openrouter_key(http, base_url, api_key, provider).await?;
    }

    let models_url = api_url(base_url, "models");
    let mut request_builder = http.get(&models_url);
    if let Some(api_key) = api_key {
        request_builder = request_builder.header("Authorization", format!("Bearer {api_key}"));
    }
    let response = request_builder.send().await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(error_from_body(status, error_text, provider));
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

fn is_openrouter(base_url: Option<&str>, credential_provider: Option<&str>) -> bool {
    if credential_provider.is_some_and(|p| p.eq_ignore_ascii_case("openrouter")) {
        return true;
    }
    base_url.is_some_and(|raw| {
        let without_scheme = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
        let authority = without_scheme.split('/').next().unwrap_or("");
        let host = authority.split('@').next_back().unwrap_or(authority);
        let host = host.split(':').next().unwrap_or(host);
        host.eq_ignore_ascii_case("openrouter.ai")
            || host.to_ascii_lowercase().ends_with(".openrouter.ai")
    })
}

async fn validate_openrouter_key(
    http: &Client,
    base_url: Option<&str>,
    api_key: &str,
    provider: &str,
) -> Result<(), InferenceError> {
    let key_url = api_url(base_url, "key");
    let response = http
        .get(&key_url)
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(error_from_body(status, error_text, provider));
    }

    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse OpenRouter key response: {e}"))
    })?;

    if let Some(data) = body.get("data") {
        if data
            .get("is_provisioning_key")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(InferenceError::api_error_from_body(
                403,
                "OpenRouter provisioning keys cannot be used for inference".to_string(),
            ));
        }

        if data
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(InferenceError::api_error_from_body(
                403,
                "OpenRouter API key is disabled".to_string(),
            ));
        }

        if let Some(limit_remaining) = data.get("limit_remaining").and_then(Value::as_f64)
            && limit_remaining.is_finite()
            && limit_remaining <= 0.0
        {
            let usage = data.get("usage").and_then(Value::as_f64);
            let limit = data.get("limit").and_then(Value::as_f64);
            let message = match (usage, limit) {
                (Some(u), Some(l)) if u.is_finite() && l.is_finite() => {
                    format!("OpenRouter key limit exceeded (${u:.2} of ${l:.2} used)")
                }
                _ => format!("OpenRouter key limit exceeded ({limit_remaining:.2} remaining)"),
            };
            return Err(InferenceError::InsufficientQuota {
                provider: provider.to_string(),
                message,
            });
        }

        if let Some(remaining_usd) = data
            .get("effective_budget")
            .and_then(|budget| budget.get("remaining_usd"))
            .and_then(Value::as_f64)
            && remaining_usd.is_finite()
            && remaining_usd <= 0.0
        {
            return Err(InferenceError::InsufficientQuota {
                provider: provider.to_string(),
                message: format!(
                    "OpenRouter workspace budget exhausted (${remaining_usd:.2} remaining)"
                ),
            });
        }
    }

    Ok(())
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
    message.contains("quota")
        || message.contains("billing")
        || message.contains("credit")
        || message.contains("key limit exceeded")
        || message.contains("spend limit")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode as AxumStatus},
        response::IntoResponse,
        routing::get,
    };
    use serde_json::json;

    use super::*;
    use crate::inference::MemoryCredentialStore;

    #[derive(Clone)]
    struct MockOpenRouterState {
        key_status: AxumStatus,
        key_body: Value,
        key_hits: Arc<AtomicUsize>,
        models_hits: Arc<AtomicUsize>,
    }

    async fn spawn_mock_server(state: MockOpenRouterState) -> String {
        let app = Router::new()
            .route(
                "/api/v1/key",
                get(
                    |State(st): State<MockOpenRouterState>, headers: HeaderMap| async move {
                        st.key_hits.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            headers.get("authorization").is_some(),
                            "expected Authorization header on /api/v1/key"
                        );
                        (st.key_status, Json(st.key_body)).into_response()
                    },
                ),
            )
            .route(
                "/api/v1/models",
                get(|State(st): State<MockOpenRouterState>| async move {
                    st.models_hits.fetch_add(1, Ordering::SeqCst);
                    (
                        AxumStatus::OK,
                        Json(json!({
                            "data": [
                                { "id": "openai/gpt-5" },
                                { "id": "anthropic/claude-opus-4" }
                            ]
                        })),
                    )
                }),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("mock local_addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve mock");
        });
        format!("http://{addr}/api/v1")
    }

    fn creds_for(provider: &str, key: &str) -> Arc<dyn CredentialStore> {
        let store = MemoryCredentialStore::new();
        store
            .set(provider, key.to_string())
            .expect("set credential");
        Arc::new(store)
    }

    #[tokio::test]
    async fn openrouter_list_models_rejects_401_key_even_when_models_is_public() {
        let key_hits = Arc::new(AtomicUsize::new(0));
        let models_hits = Arc::new(AtomicUsize::new(0));
        let base_url = spawn_mock_server(MockOpenRouterState {
            key_status: AxumStatus::UNAUTHORIZED,
            key_body: json!({ "error": { "message": "User not found.", "code": 401 } }),
            key_hits: key_hits.clone(),
            models_hits: models_hits.clone(),
        })
        .await;

        let err = list_models(
            &Client::new(),
            &creds_for("openrouter", "sk-or-v1-bogus"),
            Some(&base_url),
            Some("openrouter"),
        )
        .await
        .expect_err("invalid OpenRouter key must fail validation");

        assert!(
            matches!(err, InferenceError::ApiError { status: 401, .. }),
            "expected ApiError(401), got {err:?}"
        );
        assert_eq!(key_hits.load(Ordering::SeqCst), 1);
        assert_eq!(models_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn openrouter_list_models_rejects_exhausted_key_limit() {
        let key_hits = Arc::new(AtomicUsize::new(0));
        let models_hits = Arc::new(AtomicUsize::new(0));
        let base_url = spawn_mock_server(MockOpenRouterState {
            key_status: AxumStatus::OK,
            key_body: json!({
                "data": {
                    "label": "sk-or-v1-test",
                    "usage": 166.06,
                    "limit": 150.0,
                    "limit_remaining": 0.0,
                    "is_provisioning_key": false
                }
            }),
            key_hits: key_hits.clone(),
            models_hits: models_hits.clone(),
        })
        .await;

        let err = list_models(
            &Client::new(),
            &creds_for("openrouter", "sk-or-v1-capped"),
            Some(&base_url),
            Some("openrouter"),
        )
        .await
        .expect_err("exhausted OpenRouter key must fail validation");

        match err {
            InferenceError::InsufficientQuota { provider, message } => {
                assert_eq!(provider, "openrouter");
                assert!(message.contains("$166.06 of $150.00"), "got: {message}");
            }
            other => panic!("expected InsufficientQuota, got {other:?}"),
        }
        assert_eq!(key_hits.load(Ordering::SeqCst), 1);
        assert_eq!(models_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn openrouter_list_models_rejects_exhausted_effective_budget() {
        let base_url = spawn_mock_server(MockOpenRouterState {
            key_status: AxumStatus::OK,
            key_body: json!({
                "data": {
                    "usage": 50.0,
                    "limit": null,
                    "limit_remaining": null,
                    "effective_budget": {
                        "remaining_usd": -0.5
                    }
                }
            }),
            key_hits: Arc::new(AtomicUsize::new(0)),
            models_hits: Arc::new(AtomicUsize::new(0)),
        })
        .await;

        let err = list_models(
            &Client::new(),
            &creds_for("openrouter", "sk-or-v1-budget-spent"),
            Some(&base_url),
            Some("openrouter"),
        )
        .await
        .expect_err("exhausted workspace budget must fail validation");

        assert!(
            matches!(err, InferenceError::InsufficientQuota { .. }),
            "expected InsufficientQuota, got {err:?}"
        );
    }

    #[tokio::test]
    async fn openrouter_list_models_rejects_provisioning_and_disabled_keys() {
        for body in [
            json!({ "data": { "is_provisioning_key": true, "limit": null, "limit_remaining": null } }),
            json!({ "data": { "disabled": true, "limit": null, "limit_remaining": null } }),
        ] {
            let base_url = spawn_mock_server(MockOpenRouterState {
                key_status: AxumStatus::OK,
                key_body: body,
                key_hits: Arc::new(AtomicUsize::new(0)),
                models_hits: Arc::new(AtomicUsize::new(0)),
            })
            .await;

            let err = list_models(
                &Client::new(),
                &creds_for("openrouter", "sk-or-v1-non-inference"),
                Some(&base_url),
                Some("openrouter"),
            )
            .await
            .expect_err("provisioning or disabled key must fail validation");

            assert!(
                matches!(err, InferenceError::ApiError { status: 403, .. }),
                "expected ApiError(403), got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn openrouter_list_models_succeeds_for_unlimited_and_funded_keys() {
        for body in [
            json!({ "data": { "usage": 12.5, "limit": null, "limit_remaining": null } }),
            json!({ "data": { "usage": 12.5, "limit": 100.0, "limit_remaining": 87.5 } }),
        ] {
            let key_hits = Arc::new(AtomicUsize::new(0));
            let models_hits = Arc::new(AtomicUsize::new(0));
            let base_url = spawn_mock_server(MockOpenRouterState {
                key_status: AxumStatus::OK,
                key_body: body,
                key_hits: key_hits.clone(),
                models_hits: models_hits.clone(),
            })
            .await;

            let models = list_models(
                &Client::new(),
                &creds_for("openrouter", "sk-or-v1-valid"),
                Some(&base_url),
                Some("openrouter"),
            )
            .await
            .expect("valid OpenRouter key should list models");

            assert_eq!(models, vec!["openai/gpt-5", "anthropic/claude-opus-4"]);
            assert_eq!(key_hits.load(Ordering::SeqCst), 1);
            assert_eq!(models_hits.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn non_openrouter_provider_skips_key_endpoint_probe() {
        let key_hits = Arc::new(AtomicUsize::new(0));
        let models_hits = Arc::new(AtomicUsize::new(0));
        let base_url = spawn_mock_server(MockOpenRouterState {
            key_status: AxumStatus::UNAUTHORIZED,
            key_body: json!({ "error": { "message": "should not be called" } }),
            key_hits: key_hits.clone(),
            models_hits: models_hits.clone(),
        })
        .await;

        let models = list_models(
            &Client::new(),
            &creds_for("openai", "sk-openai-valid"),
            Some(&base_url),
            Some("openai"),
        )
        .await
        .expect("non-OpenRouter provider should only call /models");

        assert_eq!(models.len(), 2);
        assert_eq!(key_hits.load(Ordering::SeqCst), 0);
        assert_eq!(models_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn error_from_body_classifies_openrouter_403_key_limit_exceeded_as_insufficient_quota() {
        let body = json!({
            "error": {
                "message": "Key limit exceeded (total limit). Manage it using https://openrouter.ai/workspaces/default/keys/test $166.06 of $150.00 used; does not reset. Limit: Per-API key limit.",
                "code": 403
            }
        })
        .to_string();

        let err = error_from_body(StatusCode::FORBIDDEN, body, "openrouter");
        assert!(
            matches!(err, InferenceError::InsufficientQuota { ref provider, .. } if provider == "openrouter"),
            "expected InsufficientQuota, got {err:?}"
        );
    }

    #[test]
    fn is_openrouter_matches_provider_or_openrouter_host_only() {
        assert!(is_openrouter(None, Some("openrouter")));
        assert!(is_openrouter(None, Some("OpenRouter")));
        assert!(is_openrouter(
            Some("https://openrouter.ai/api/v1"),
            Some("custom")
        ));
        assert!(is_openrouter(
            Some("https://api.openrouter.ai/api/v1"),
            None
        ));
        assert!(!is_openrouter(
            Some("https://api.openai.com"),
            Some("openai")
        ));
        assert!(!is_openrouter(
            Some("https://example.com/openrouter.ai/v1"),
            Some("custom")
        ));
    }
}
