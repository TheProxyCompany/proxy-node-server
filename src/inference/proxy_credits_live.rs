use super::*;

pub(super) const LIVE_SESSIONS_PATH: &str = "/v1/live/sessions";

pub async fn live_session_websocket_request(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, InferenceError> {
    let origin = default_origin()?;
    live_session_websocket_request_at_origin(context, &origin).await
}

pub async fn live_session_websocket_request_at_origin(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    origin: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, InferenceError> {
    let identity = resolve_billing_identity(context).await?;
    signed_live_session_websocket_request(
        &context.identity,
        origin,
        LIVE_SESSIONS_PATH,
        &identity.username,
        &identity.registry_device_id,
    )
}

pub async fn live_session_websocket_request_for_endpoint(
    context: &RemoteOrchardContext<impl crate::mesh_sync::host::MeshPoolHost>,
    endpoint: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, InferenceError> {
    let identity = resolve_billing_identity(context).await?;
    signed_websocket_request(
        &context.identity,
        endpoint,
        &identity.username,
        &identity.registry_device_id,
    )
}

pub fn is_proxy_credits_live_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    ["wss://", "ws://", "https://", "http://"]
        .into_iter()
        .find_map(|scheme| trimmed.strip_prefix(scheme))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| {
            let host = authority
                .rsplit('@')
                .next()
                .unwrap_or(authority)
                .split(':')
                .next()
                .unwrap_or_default();
            host.eq_ignore_ascii_case("api.theproxycompany.com")
                || host.eq_ignore_ascii_case("api.staging.theproxycompany.com")
        })
}

fn websocket_origin(origin: &str) -> Result<String, InferenceError> {
    let origin = origin.trim().trim_end_matches('/');
    if let Some(rest) = origin.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if let Some(rest) = origin.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else if origin.starts_with("wss://") || origin.starts_with("ws://") {
        Ok(origin.to_string())
    } else {
        Err(InferenceError::InvalidRequest(format!(
            "Invalid Proxy Credits origin: {origin}"
        )))
    }
}

fn signed_live_session_websocket_request(
    identity: &crate::device_identity::DeviceIdentityHandle,
    origin: &str,
    path: &str,
    username: &str,
    device_id: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, InferenceError> {
    let ws_origin = websocket_origin(origin)?;
    signed_websocket_request(identity, &format!("{ws_origin}{path}"), username, device_id)
}

fn signed_websocket_request(
    identity: &crate::device_identity::DeviceIdentityHandle,
    ws_url: &str,
    username: &str,
    device_id: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, InferenceError> {
    let env = crate::network_env::ProxyNetworkEnv::current();
    env.validate_outbound_url(ws_url)
        .map_err(InferenceError::InvalidRequest)?;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let mut request = ws_url.into_client_request().map_err(|e| {
        InferenceError::InvalidRequest(format!("Invalid Live speech endpoint: {e}"))
    })?;
    let signed_path = match request.uri().path() {
        "" => "/",
        p => p,
    };
    let request_id = uuid::Uuid::new_v4().to_string();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| InferenceError::Internal(e.to_string()))?
        .as_secs()
        .to_string();
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(b""));
    let signature = URL_SAFE_NO_PAD.encode(
        identity
            .sign(canonical_payload(username, "GET", signed_path, &timestamp, &hash).as_bytes()),
    );
    let headers = request.headers_mut();
    for (name, value) in [
        ("user-agent", "Proxy/1.0 (proxy-credits-live)"),
        ("x-proxy-username", username),
        ("x-proxy-request-id", request_id.as_str()),
        ("x-proxy-device-id", device_id),
        ("x-proxy-device-timestamp", timestamp.as_str()),
        ("x-proxy-device-auth-version", "2"),
        ("x-proxy-device-body-sha256", hash.as_str()),
        ("x-proxy-device-signature", signature.as_str()),
    ] {
        headers.insert(
            name,
            value.parse().map_err(|e| {
                InferenceError::Internal(format!("Invalid Proxy Credits header: {e}"))
            })?,
        );
    }
    if let Some((client_id, client_secret)) = env.staging_access_headers() {
        for (name, value) in [
            ("cf-access-client-id", client_id),
            ("cf-access-client-secret", client_secret),
        ] {
            headers.insert(
                name,
                value.parse().map_err(|e| {
                    InferenceError::Internal(format!("Invalid Cloudflare Access header: {e}"))
                })?,
            );
        }
    }
    Ok(request)
}
