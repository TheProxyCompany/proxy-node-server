use reqwest::Client;
use serde_json::Value;

use super::{build_request, finish_responses_stream};
use crate::inference::types::InferenceRequest;
use crate::inference::{InferenceError, InferenceStream};

/// Build a Responses API payload compatible with `chatgpt.com/backend-api/codex/responses`.
pub fn build_codex_subscription_request(request: &InferenceRequest) -> Value {
    let mut body = build_request(request);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("store".to_string(), Value::Bool(false));
        obj.insert("stream".to_string(), Value::Bool(true));
        if obj
            .get("instructions")
            .is_none_or(|v| v.is_null() || !v.is_string())
        {
            obj.insert("instructions".to_string(), Value::String(String::new()));
        }
        // The ChatGPT Codex Responses endpoint rejects sampling knobs and max_output_tokens with HTTP 400.
        obj.remove("temperature");
        obj.remove("top_p");
        obj.remove("max_output_tokens");
    }
    body
}

async fn send_codex_subscription_once(
    http: &Client,
    token: &crate::codex_mesh::CodexOAuthToken,
    body: &Value,
) -> Result<reqwest::Response, InferenceError> {
    let mut builder = http
        .post(crate::codex_mesh::DEFAULT_CHATGPT_CODEX_RESPONSES_URL)
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("originator", "codex_cli_rs")
        .header("Authorization", format!("Bearer {}", token.access_token));
    if let Some(account_id) = token.account_id.as_deref() {
        builder = builder.header("ChatGPT-Account-Id", account_id);
    }
    Ok(builder.json(body).send().await?)
}

/// Send a streaming Responses API request directly to ChatGPT's Codex backend
/// using the user's local Codex OAuth credentials (`$CODEX_HOME/auth.json` or `~/.codex/auth.json`).
pub async fn stream_codex_subscription(
    http: &Client,
    request: InferenceRequest,
) -> Result<InferenceStream, InferenceError> {
    let mut token = crate::codex_mesh::read_local_codex_oauth_token(None)
        .ok_or_else(|| InferenceError::NoCredentials("codex-subscription".to_string()))?;
    if token.is_expired_with_skew(60) {
        if !token.has_refresh_token {
            return Err(InferenceError::ApiError {
                status: 401,
                message: "Local Codex OAuth access token expired and no refresh token is available"
                    .to_string(),
                error_type: Some("authentication_error".to_string()),
                code: Some("token_expired".to_string()),
            });
        }
        let http_clone = http.clone();
        token = crate::codex_mesh::shared_codex_refresh_coordinator()
            .refresh_once(None, Some(token.access_token.as_str()), move || {
                Box::pin(async move {
                    crate::codex_mesh::refresh_local_codex_oauth_token(&http_clone, None)
                        .await
                        .map(|_| ())
                })
            })
            .await
            .map_err(|msg| InferenceError::ApiError {
                status: 401,
                message: msg,
                error_type: Some("authentication_error".to_string()),
                code: Some("token_refresh_failed".to_string()),
            })?;
    }

    let body = build_codex_subscription_request(&request);
    tracing::debug!(
        model = %request.model.name,
        api_url = crate::codex_mesh::DEFAULT_CHATGPT_CODEX_RESPONSES_URL,
        "sending codex subscription responses inference request"
    );

    let response = send_codex_subscription_once(http, &token, &body).await?;
    let response =
        if response.status() == reqwest::StatusCode::UNAUTHORIZED && token.has_refresh_token {
            let http_clone = http.clone();
            match crate::codex_mesh::shared_codex_refresh_coordinator()
                .refresh_once(None, Some(token.access_token.as_str()), move || {
                    Box::pin(async move {
                        crate::codex_mesh::refresh_local_codex_oauth_token(&http_clone, None)
                            .await
                            .map(|_| ())
                    })
                })
                .await
            {
                Ok(refreshed) => send_codex_subscription_once(http, &refreshed, &body).await?,
                Err(_) => response,
            }
        } else {
            response
        };

    finish_responses_stream(response, "codex-subscription", &request).await
}
