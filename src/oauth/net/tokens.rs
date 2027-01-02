//! `/oauth/token`, `/oauth/revoke`, and `/oauth/userinfo` route handlers.

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::super::oidc::userinfo as build_userinfo;
use super::super::{
    Consent, Store, TokenRequest, insufficient_scope, scope_has_openid, www_authenticate,
};
use super::{At, address, blocking, cors, failed, json, now};

pub(super) async fn token<S, C>(
    State(At { server, .. }): State<At<S, C>>,
    body: Result<Form<TokenRequest>, axum::extract::rejection::FormRejection>,
) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let request = match body {
        Ok(Form(request)) => request,
        Err(rejection) => {
            return json(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": "invalid_request", "error_description": rejection.body_text() }),
            );
        }
    };
    let at = now();
    match blocking(server, move |server| server.token(request, at)).await {
        Ok(Ok(Ok(issued))) => json(StatusCode::OK, &issued),
        Ok(Ok(Err(refusal))) => json(
            StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::BAD_REQUEST),
            &refusal,
        ),
        Ok(Err(error)) => failed(error),
        Err(response) => *response,
    }
}

#[derive(serde::Deserialize)]
pub(super) struct Revocation {
    token: Option<String>,
}

pub(super) async fn revoke<S, C>(
    State(At { server, .. }): State<At<S, C>>,
    body: Result<Form<Revocation>, axum::extract::rejection::FormRejection>,
) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let Ok(Form(Revocation { token: Some(token) })) = body else {
        return json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "invalid_request", "error_description": "token is required." }),
        );
    };
    let at = now();
    match blocking(server, move |server| server.revoke(&token, at)).await {
        Ok(Ok(())) => cors(StatusCode::OK.into_response()),
        Ok(Err(error)) => failed(error),
        Err(response) => *response,
    }
}

fn bearer_from(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_string())
}

pub(super) async fn userinfo<S, C>(
    State(At { server, issuer, .. }): State<At<S, C>>,
    headers: HeaderMap,
) -> Response
where
    S: Store + 'static,
    C: Consent + 'static,
{
    let issuer = match address(&issuer) {
        Ok(issuer) => issuer,
        Err(response) => return *response,
    };
    let unauthorized = || {
        let mut response = json(
            StatusCode::UNAUTHORIZED,
            &serde_json::json!({
                "error": "invalid_token",
                "error_description": "A valid Bearer token with openid scope is required."
            }),
        );
        if let Ok(value) = www_authenticate(&issuer, Some("openid")).parse() {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
        response
    };
    let Some(bearer) = bearer_from(&headers) else {
        return unauthorized();
    };
    let at = now();
    let token = match blocking(server, move |server| server.admit(&bearer, at)).await {
        Ok(Ok(Some(token))) => token,
        Ok(Ok(None)) => return unauthorized(),
        Ok(Err(error)) => return failed(error),
        Err(response) => return *response,
    };
    if !scope_has_openid(token.scope.as_deref()) {
        let mut response = json(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "insufficient_scope",
                "error_description": "This token does not grant the openid scope."
            }),
        );
        if let Ok(value) = insufficient_scope(&issuer, "openid").parse() {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
        return response;
    }
    json(
        StatusCode::OK,
        &build_userinfo(&issuer, token.scope.as_deref()),
    )
}
