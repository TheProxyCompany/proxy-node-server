use super::*;
use rand_core::{OsRng, RngCore};

const PROXY_CREDITS_USER_AGENT: &str = "Proxy/1.0 (proxy-credits)";
const MAX_EDGE_HTML_RETRIES: u8 = 3;
const EDGE_HTML_BODY_LIMIT: usize = 64 * 1024;

pub async fn request_raw(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    request_raw_at_origin(
        context,
        http,
        ORIGIN,
        method,
        path_and_query,
        content_type,
        body,
    )
    .await
}

pub async fn post_raw_responses_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    origin: &str,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    send_signed_response(
        http,
        &ProxyCreditsSigner::new(context, origin),
        reqwest::Method::POST,
        "/v1/responses",
        Some("application/json"),
        &[("accept", "text/event-stream")],
        request_id,
        body,
    )
    .await
}

pub async fn request_raw_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    origin: &str,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    let request_id = uuid::Uuid::new_v4().to_string();
    send_signed_bytes(
        http,
        &ProxyCreditsSigner::new(context, origin),
        method,
        path_and_query,
        content_type,
        &request_id,
        body,
    )
    .await
}

async fn send_signed_bytes(
    http: &Client,
    signer: &ProxyCreditsSigner,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    let response = send_signed_response(
        http,
        signer,
        method,
        path_and_query,
        content_type,
        &[],
        request_id,
        body,
    )
    .await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        return Err(InferenceError::api_error_from_body(status, text));
    }
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_signed_response(
    http: &Client,
    signer: &ProxyCreditsSigner,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    let origin = signer.origin.trim_end_matches('/');
    let url = format!("{origin}{path_and_query}");
    let parsed_url = reqwest::Url::parse(&url)
        .map_err(|e| InferenceError::InvalidRequest(format!("Invalid Proxy Credits URL: {e}")))?;
    let signed_path = parsed_url.path().to_string();
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(&body));
    let body = bytes::Bytes::from(body);
    let mut billing = signer.billing_identity().await?;
    let mut refreshed = false;
    let mut edge_retries: u8 = 0;
    for attempt in 0..8 {
        let username = &billing.username;
        let device_id = &billing.registry_device_id;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| InferenceError::Internal(e.to_string()))?
            .as_secs()
            .to_string();
        let signature = URL_SAFE_NO_PAD.encode(
            signer.identity.sign(
                canonical_payload(username, method.as_str(), &signed_path, &timestamp, &hash)
                    .as_bytes(),
            ),
        );
        let mut builder = http
            .request(method.clone(), parsed_url.clone())
            .header("user-agent", PROXY_CREDITS_USER_AGENT)
            .header("x-proxy-username", username)
            .header("x-proxy-request-id", request_id)
            .header("x-proxy-device-id", device_id)
            .header("x-proxy-device-timestamp", timestamp)
            .header("x-proxy-device-auth-version", "2")
            .header("x-proxy-device-body-sha256", &hash)
            .header("x-proxy-device-signature", signature);
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        if !body.is_empty()
            || matches!(
                method,
                reqwest::Method::POST | reqwest::Method::PUT | reqwest::Method::PATCH
            )
        {
            builder = builder.body(body.clone());
        }
        let response = builder.send().await?;
        let status = response.status().as_u16();
        if status == 401 && !refreshed && attempt < 7 {
            const LIMIT: usize = 64 * 1024;
            if response
                .content_length()
                .is_some_and(|len| len > LIMIT as u64)
            {
                return Ok(response);
            }
            let (parts, body) = axum::http::Response::<reqwest::Body>::from(response).into_parts();
            let bytes = axum::body::to_bytes(axum::body::Body::new(body), LIMIT)
                .await
                .map_err(|e| {
                    InferenceError::api_error_from_body(
                        401,
                        format!("Could not read the authorization response: {e}"),
                    )
                })?;
            let error = InferenceError::api_error_from_body(
                401,
                String::from_utf8_lossy(&bytes).into_owned(),
            );
            let billing_error = error.api_error_type() == Some("proxy_billing_error")
                || (signed_path.starts_with("/v1beta/")
                    && error.api_error_type() == Some("UNAUTHENTICATED"));
            if !billing_error
                || !matches!(
                    error.api_error_code(),
                    Some(
                        "unknown device"
                            | "unknown_device"
                            | "invalid device signature"
                            | "invalid_device_signature"
                            | "device request timestamp out of range"
                            | "device_request_timestamp_out_of_range"
                    )
                )
            {
                return Ok(axum::http::Response::from_parts(parts, bytes).into());
            }
            // Signed timestamps have whole-second resolution.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let next = signer.billing_identity().await?;
            if next.username != billing.username {
                return Err(setup_required());
            }
            billing = next;
            refreshed = true;
            continue;
        }
        if status == 409 && attempt < 7 {
            let text = response.text().await.unwrap_or_default();
            // This exact response is issued before admission or dispatch. Reuse the
            // same request ID, and never retry a network error or an ambiguous paid
            // request: those may already have consumed tokens.
            if retryable_admission_rejection(409, &text) {
                tokio::time::sleep(std::time::Duration::from_millis(
                    (250u64 << attempt).min(4_000),
                ))
                .await;
                continue;
            }
            return Err(InferenceError::api_error_from_body(409, text));
        }
        if is_retryable_edge_status(status)
            && edge_retries < MAX_EDGE_HTML_RETRIES
            && attempt < 7
            && !has_proxy_origin_header(response.headers())
        {
            if is_cloudflare_mitigated_header(response.headers()) {
                let delay_ms = edge_retry_delay_ms(edge_retries);
                edge_retries += 1;
                tracing::warn!(
                    status,
                    edge_retries,
                    request_id,
                    delay_ms,
                    "Retrying pre-origin Cloudflare mitigated response"
                );
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                continue;
            }
            if is_html_content_type(response.headers()) {
                if response
                    .content_length()
                    .is_some_and(|len| len > EDGE_HTML_BODY_LIMIT as u64)
                {
                    return Ok(response);
                }
                let (parts, resp_body) =
                    axum::http::Response::<reqwest::Body>::from(response).into_parts();
                let bytes =
                    axum::body::to_bytes(axum::body::Body::new(resp_body), EDGE_HTML_BODY_LIMIT)
                        .await
                        .map_err(|e| {
                            InferenceError::api_error_from_body(
                                status,
                                format!("Could not read the edge error response: {e}"),
                            )
                        })?;
                if has_cloudflare_edge_marker(&String::from_utf8_lossy(&bytes)) {
                    let delay_ms = edge_retry_delay_ms(edge_retries);
                    edge_retries += 1;
                    tracing::warn!(
                        status,
                        edge_retries,
                        request_id,
                        delay_ms,
                        "Retrying pre-origin Cloudflare HTML response"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    continue;
                }
                return Ok(axum::http::Response::from_parts(parts, bytes).into());
            }
        }
        return Ok(response);
    }
    unreachable!("last attempt returns without retrying")
}

pub(super) async fn compact_signed(
    http: &Client,
    signer: &ProxyCreditsSigner,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
) -> Result<super::responses::CompactedWindow, InferenceError> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let mut payload = json!({
        "model": model,
        "input": input,
    });
    if let Some(instructions) = instructions {
        payload["instructions"] = json!(instructions);
    }
    let response = send_signed_bytes(
        http,
        signer,
        reqwest::Method::POST,
        COMPACT_PATH,
        Some("application/json"),
        &request_id,
        serde_json::to_vec(&payload)?,
    )
    .await?;
    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse compact response: {e}"))
    })?;
    super::responses::parse_compact_window(body)
}

fn retryable_admission_rejection(status: u16, body: &str) -> bool {
    status == 409
        && serde_json::from_str::<Value>(body)
            .ok()
            .is_some_and(|value| {
                let Some(error) = value.get("error") else {
                    return false;
                };
                error.as_str() == Some("billing_operation_in_progress")
                    || (error.get("type").and_then(Value::as_str) == Some("proxy_billing_error")
                        && error.get("code").and_then(Value::as_str)
                            == Some("billing_operation_in_progress"))
            })
}

/// Only status codes that Cloudflare emits before dispatching to the origin Worker:
/// WAF/challenge blocks (403, 429) and pre-origin TCP/TLS/DNS failures (521-523,
/// 525, 526, 530). Post-dispatch statuses (502, 503, 504, 520, 524) are excluded
/// so an already-admitted paid request is never retried into a 409 conflict.
fn is_retryable_edge_status(status: u16) -> bool {
    matches!(status, 403 | 429 | 521 | 522 | 523 | 525 | 526 | 530)
}

fn has_proxy_origin_header(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .keys()
        .any(|name| name.as_str().starts_with("x-proxy-"))
}

fn is_html_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("text/html"))
}

fn is_cloudflare_mitigated_header(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get("cf-mitigated")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("challenge"))
}

/// Matches Cloudflare-specific challenge/block DOM markers rather than generic
/// prose ("attention required!", "cloudflare") or universal request metadata
/// ("cf-ray"), which can appear on origin-generated HTML responses.
fn has_cloudflare_edge_marker(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("__cf_chl_")
        || lower.contains("/cdn-cgi/challenge-platform")
        || lower.contains("cf-error-details")
        || lower.contains("id=\"cf-wrapper\"")
}

fn edge_retry_delay_ms(retry: u8) -> u64 {
    let base = (250u64 << retry).min(2_000);
    let jitter = u64::from(OsRng.next_u32()) % (base / 2 + 1);
    base + jitter
}
