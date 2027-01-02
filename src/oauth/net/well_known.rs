//! OAuth 2.1, RFC 9728, OIDC Discovery, and JWKS routes under `/.well-known`.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;

use crate::identity::DeviceIdentity;

use super::super::oidc::{jwks, openid_configuration};
use super::super::{resource_metadata, server_metadata};
use super::{Issuer, address, json, preflight};

#[derive(Clone)]
struct WellKnownState {
    issuer: Issuer,
    signer: Option<Arc<DeviceIdentity>>,
}

/// `/oauth-authorization-server`, `/oauth-protected-resource`,
/// `/openid-configuration`, and `/jwks.json`: mount under `/.well-known`.
pub fn well_known_router(issuer: Issuer) -> Router {
    well_known_router_with_signer(issuer, None)
}

/// [`well_known_router`] with an explicit [`DeviceIdentity`] signer so
/// `/.well-known/jwks.json` publishes the node's P-256 ES256 verification key.
pub fn well_known_router_with_signer(
    issuer: Issuer,
    signer: Option<Arc<DeviceIdentity>>,
) -> Router {
    Router::new()
        .route(
            "/oauth-authorization-server",
            get(authorization_server_metadata).options(preflight),
        )
        .route(
            "/oauth-protected-resource",
            get(protected_resource_metadata).options(preflight),
        )
        .route(
            "/oauth-protected-resource/{*rest}",
            get(protected_resource_metadata).options(preflight),
        )
        .route(
            "/openid-configuration",
            get(openid_configuration_metadata).options(preflight),
        )
        .route("/jwks.json", get(jwks_metadata).options(preflight))
        .with_state(WellKnownState { issuer, signer })
}

async fn authorization_server_metadata(State(state): State<WellKnownState>) -> Response {
    match address(&state.issuer) {
        Ok(issuer) => json(StatusCode::OK, &server_metadata(&issuer)),
        Err(response) => *response,
    }
}

async fn protected_resource_metadata(State(state): State<WellKnownState>) -> Response {
    match address(&state.issuer) {
        Ok(issuer) => json(StatusCode::OK, &resource_metadata(&issuer)),
        Err(response) => *response,
    }
}

async fn openid_configuration_metadata(State(state): State<WellKnownState>) -> Response {
    match address(&state.issuer) {
        Ok(issuer) => json(StatusCode::OK, &openid_configuration(&issuer)),
        Err(response) => *response,
    }
}

async fn jwks_metadata(State(state): State<WellKnownState>) -> Response {
    json(StatusCode::OK, &jwks(state.signer.as_deref()))
}
