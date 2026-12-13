use super::*;

pub async fn post_raw_responses(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    request_id: &str,
    body: Vec<u8>,
) -> Result<(reqwest::Response, String), InferenceError> {
    post_raw_responses_with_sink(context, http, request_id, body, &PaidAttemptSink::default()).await
}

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
) -> Result<(reqwest::Response, String), InferenceError> {
    post_raw_responses_at_origin_with_sink(
        context,
        http,
        origin,
        request_id,
        body,
        &PaidAttemptSink::default(),
    )
    .await
}

pub async fn post_raw_responses_at_origin_with_sink(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    http: &Client,
    origin: &str,
    request_id: &str,
    body: Vec<u8>,
    sink: &PaidAttemptSink,
) -> Result<(reqwest::Response, String), InferenceError> {
    let identity = resolve_billing_identity(context).await?;
    sink.record(request_id, &identity.username);
    let response = send_signed_response(
        http,
        &context.identity,
        origin,
        reqwest::Method::POST,
        "/v1/responses",
        Some("application/json"),
        &[("accept", "text/event-stream")],
        &identity.username,
        &identity.registry_device_id,
        request_id,
        body,
    )
    .await?;
    Ok((response, identity.username.to_ascii_lowercase()))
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
    let identity = resolve_billing_identity(context).await?;
    let request_id = uuid::Uuid::new_v4().to_string();
    send_signed_bytes(
        http,
        &context.identity,
        origin,
        method,
        path_and_query,
        content_type,
        &identity.username,
        &identity.registry_device_id,
        &request_id,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_signed(
    http: &Client,
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    path: &str,
    username: &str,
    device_id: &str,
    request_id: &str,
    payload: Value,
    sink: &PaidAttemptSink,
) -> Result<reqwest::Response, InferenceError> {
    let body = serde_json::to_vec(&payload)?;
    sink.record(request_id, username);
    send_signed_bytes(
        http,
        identity,
        origin,
        reqwest::Method::POST,
        path,
        Some("application/json"),
        username,
        device_id,
        request_id,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_signed_bytes(
    http: &Client,
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    username: &str,
    device_id: &str,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    let response = send_signed_response(
        http,
        identity,
        origin,
        method,
        path_and_query,
        content_type,
        &[],
        username,
        device_id,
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
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    method: reqwest::Method,
    path_and_query: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    username: &str,
    device_id: &str,
    request_id: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, InferenceError> {
    let origin = origin.trim_end_matches('/');
    let url = format!("{origin}{path_and_query}");
    let parsed_url = reqwest::Url::parse(&url)
        .map_err(|e| InferenceError::InvalidRequest(format!("Invalid Proxy Credits URL: {e}")))?;
    let signed_path = parsed_url.path().to_string();
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(&body));
    for attempt in 0..8 {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| InferenceError::Internal(e.to_string()))?
            .as_secs()
            .to_string();
        let signature = URL_SAFE_NO_PAD.encode(
            identity.sign(
                canonical_payload(username, method.as_str(), &signed_path, &timestamp, &hash)
                    .as_bytes(),
            ),
        );
        let mut builder = http
            .request(method.clone(), parsed_url.clone())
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
        if response.status().as_u16() == 409 && attempt < 7 {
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
        return Ok(response);
    }
    unreachable!("last attempt returns without retrying")
}

#[cfg(test)]
pub async fn stream_signed(
    http: &Client,
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    username: &str,
    device_id: &str,
    request: Value,
) -> Result<InferenceStream, InferenceError> {
    let model = request["model"].as_str().unwrap_or_default().to_string();
    let request_id = uuid::Uuid::new_v4().to_string();
    let response = post_signed(
        http,
        identity,
        origin,
        PATH,
        username,
        device_id,
        &request_id,
        request,
        &PaidAttemptSink::default(),
    )
    .await?;
    Ok(chat_completions::stream_response(response, model).await)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn compact_signed(
    http: &Client,
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    username: &str,
    device_id: &str,
    model: &str,
    input: Vec<Value>,
    instructions: Option<&str>,
    sink: &PaidAttemptSink,
) -> Result<super::responses::CompactedWindow, InferenceError> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let mut payload = json!({
        "model": model,
        "input": input,
    });
    if let Some(instructions) = instructions {
        payload["instructions"] = json!(instructions);
    }
    let response = post_signed(
        http,
        identity,
        origin,
        COMPACT_PATH,
        username,
        device_id,
        &request_id,
        payload,
        sink,
    )
    .await?;
    let body: Value = response.json().await.map_err(|e| {
        InferenceError::StreamParse(format!("Failed to parse compact response: {e}"))
    })?;
    let mut window = super::responses::parse_compact_window(body)?;
    window.request_id = Some(request_id);
    window.billing_address = Some(username.to_ascii_lowercase());
    Ok(window)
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
