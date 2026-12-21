//! OpenID Connect Core 1.0 support for a Proxy's address (`https://<name>.proxy.ing`).
//!
//! Mints ES256 (P-256 ECDSA/SHA-256, RFC 7518 §3.4 raw 64-byte `r || s`) JWS
//! `id_token` JWTs using the node's [`DeviceIdentity`], serializes the matching
//! RFC 7517 P-256 JWK for `/.well-known/jwks.json`, builds OIDC Discovery 1.0
//! metadata for `/.well-known/openid-configuration`, and builds `/oauth/userinfo`
//! claim responses.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::identity::DeviceIdentity;

use super::{ALL_SCOPES, scope_oidc};

/// An `id_token` is valid for one hour from issue.
pub const ID_TOKEN_TTL_SECS: u64 = 60 * 60;

/// RFC 7517 P-256 public key in JWK format for ES256 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub r#use: String,
    pub kid: String,
    pub x: String,
    pub y: String,
}

/// RFC 7517 JSON Web Key Set (`/.well-known/jwks.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// OpenID Connect Discovery 1.0 metadata (`/.well-known/openid-configuration`).
#[derive(Clone, Debug, Serialize)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: String,
    pub revocation_endpoint: String,
    pub response_types_supported: [&'static str; 1],
    pub grant_types_supported: [&'static str; 1],
    pub subject_types_supported: [&'static str; 1],
    pub id_token_signing_alg_values_supported: [&'static str; 1],
    pub code_challenge_methods_supported: [&'static str; 1],
    pub token_endpoint_auth_methods_supported: [&'static str; 1],
    pub revocation_endpoint_auth_methods_supported: [&'static str; 1],
    pub scopes_supported: [&'static str; 11],
    pub claims_supported: [&'static str; 11],
    pub client_id_metadata_document_supported: bool,
}

/// OIDC `/oauth/userinfo` response claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
struct JwsHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Clone, Debug, Serialize)]
struct IdTokenClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
}

/// Extract the `<username>` from `https://<username>.proxy.ing` (or `None` if
/// the issuer is not a `<username>.proxy.ing` address).
pub fn proxy_ing_username(issuer: &str) -> Option<String> {
    let host = issuer
        .trim_end_matches('/')
        .strip_prefix("https://")
        .or_else(|| issuer.trim_end_matches('/').strip_prefix("http://"))?
        .split(['/', '?', '#'])
        .next()?
        .split(':')
        .next()?
        .to_ascii_lowercase();
    let username = host.strip_suffix(".proxy.ing")?;
    if username.is_empty() || username.contains('.') {
        return None;
    }
    Some(username.to_string())
}

/// Build the RFC 7517 P-256 JWK for a [`DeviceIdentity`].
pub fn jwk(identity: &DeviceIdentity) -> Jwk {
    let point = identity.verifying_key().to_encoded_point(false);
    let x = point
        .x()
        .map(|coords| URL_SAFE_NO_PAD.encode(&coords[..]))
        .unwrap_or_default();
    let y = point
        .y()
        .map(|coords| URL_SAFE_NO_PAD.encode(&coords[..]))
        .unwrap_or_default();
    Jwk {
        kty: "EC".to_string(),
        crv: "P-256".to_string(),
        alg: "ES256".to_string(),
        r#use: "sig".to_string(),
        kid: identity.device_id().to_hex(),
        x,
        y,
    }
}

/// Build the RFC 7517 JWK Set (`/.well-known/jwks.json`) for an optional signer.
pub fn jwks(identity: Option<&DeviceIdentity>) -> JwkSet {
    JwkSet {
        keys: identity.into_iter().map(jwk).collect(),
    }
}

/// Build OpenID Connect Discovery 1.0 metadata for `issuer`.
pub fn openid_configuration(issuer: &str) -> OpenIdConfiguration {
    let issuer = issuer.trim_end_matches('/').to_string();
    OpenIdConfiguration {
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        userinfo_endpoint: format!("{issuer}/oauth/userinfo"),
        jwks_uri: format!("{issuer}/.well-known/jwks.json"),
        registration_endpoint: format!("{issuer}/oauth/register"),
        revocation_endpoint: format!("{issuer}/oauth/revoke"),
        issuer,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["ES256"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        revocation_endpoint_auth_methods_supported: ["none"],
        scopes_supported: ALL_SCOPES,
        claims_supported: [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "nonce",
            "preferred_username",
            "name",
            "profile",
            "email",
            "email_verified",
        ],
        client_id_metadata_document_supported: true,
    }
}

/// Build the `/oauth/userinfo` claim set for a token with `scope`.
pub fn userinfo(issuer: &str, scope: Option<&str>) -> UserInfo {
    let issuer = issuer.trim_end_matches('/');
    let scopes = scope_oidc(scope);
    let wants_profile = scopes.contains(&"profile");
    let wants_email = scopes.contains(&"email");
    let username = proxy_ing_username(issuer);

    let (preferred_username, name, profile) = if wants_profile {
        (
            username.clone(),
            username.clone(),
            Some(issuer.to_string()),
        )
    } else {
        (None, None, None)
    };
    let (email, email_verified) = if wants_email {
        match username {
            Some(u) => (Some(format!("{u}@proxy.ing")), Some(true)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    UserInfo {
        sub: issuer.to_string(),
        preferred_username,
        name,
        profile,
        email,
        email_verified,
    }
}

/// Mint an ES256 JWS compact `id_token` signed by `identity`.
pub fn mint_id_token(
    identity: &DeviceIdentity,
    issuer: &str,
    client_id: &str,
    scope: Option<&str>,
    nonce: Option<&str>,
    now: u64,
) -> String {
    let issuer = issuer.trim_end_matches('/');
    let kid = identity.device_id().to_hex();
    let header = JwsHeader {
        alg: "ES256",
        typ: "JWT",
        kid: &kid,
    };
    let info = userinfo(issuer, scope);
    let claims = IdTokenClaims {
        iss: issuer,
        sub: issuer,
        aud: client_id,
        iat: now,
        exp: now.saturating_add(ID_TOKEN_TTL_SECS),
        nonce: nonce.filter(|value| !value.is_empty()),
        preferred_username: info.preferred_username,
        name: info.name,
        profile: info.profile,
        email: info.email,
        email_verified: info.email_verified,
    };

    let header_json = serde_json::to_vec(&header).unwrap_or_default();
    let claims_json = serde_json::to_vec(&claims).unwrap_or_default();
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let sig = identity.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{sig_b64}")
}
