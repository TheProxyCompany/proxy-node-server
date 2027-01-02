//! OAuth wire types, RFC 8414 / RFC 9728 metadata builders, and
//! `WWW-Authenticate` challenge formatters.

use serde::{Deserialize, Serialize};

use super::super::{ALL_SCOPES, Client};

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Registration {
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
}

/// RFC 7591 registered client metadata response.
#[derive(Clone, Debug, Serialize)]
pub struct Registered {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub client_id_issued_at: u64,
    pub token_endpoint_auth_method: &'static str,
    pub grant_types: [&'static str; 1],
    pub response_types: [&'static str; 1],
}

impl From<Client> for Registered {
    fn from(client: Client) -> Self {
        Self {
            client_id: client.id,
            client_name: client.name,
            redirect_uris: client.redirect_uris,
            client_id_issued_at: client.registered_at,
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code"],
            response_types: ["code"],
        }
    }
}

/// RFC 7591 §3.2.2 registration refusal response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistrationRefusal {
    pub error: &'static str,
    pub error_description: String,
}

/// Query parameters sent to `/oauth/authorize`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuthorizeRequest {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// Why an authorize request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Page { status: u16, message: String },
    Redirect(String),
}

/// Poll status of an authorization [`Ask`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    Waiting,
    Redirect(String),
    Denied(String),
    Redeemed,
    Gone,
}

/// Form body posted to `/oauth/token`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
}

/// RFC 6749 §5.1 token response (with optional OIDC `id_token`).
#[derive(Clone, Debug, Serialize)]
pub struct Issued {
    pub access_token: String,
    pub token_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// RFC 6749 §5.2 token error response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TokenRefusal {
    pub error: &'static str,
    pub error_description: String,
}

impl TokenRefusal {
    pub(super) fn new(error: &'static str, description: impl Into<String>) -> Self {
        Self {
            error,
            error_description: description.into(),
        }
    }

    pub fn status(&self) -> u16 {
        match self.error {
            "invalid_client" => 401,
            "server_error" => 500,
            _ => 400,
        }
    }
}

/// RFC 8414 authorization server metadata.
#[derive(Clone, Debug, Serialize)]
pub struct ServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: String,
    pub revocation_endpoint: String,
    pub response_types_supported: [&'static str; 1],
    pub grant_types_supported: [&'static str; 1],
    pub id_token_signing_alg_values_supported: [&'static str; 1],
    pub code_challenge_methods_supported: [&'static str; 1],
    pub token_endpoint_auth_methods_supported: [&'static str; 1],
    pub revocation_endpoint_auth_methods_supported: [&'static str; 1],
    pub scopes_supported: [&'static str; 11],
    pub client_id_metadata_document_supported: bool,
}

/// RFC 9728 protected resource metadata.
#[derive(Clone, Debug, Serialize)]
pub struct ResourceMetadata {
    pub resource: String,
    pub authorization_servers: [String; 1],
    pub bearer_methods_supported: [&'static str; 1],
    pub scopes_supported: [&'static str; 11],
}

pub fn server_metadata(issuer: &str) -> ServerMetadata {
    let issuer = issuer.trim_end_matches('/').to_string();
    ServerMetadata {
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        userinfo_endpoint: format!("{issuer}/oauth/userinfo"),
        jwks_uri: format!("{issuer}/.well-known/jwks.json"),
        registration_endpoint: format!("{issuer}/oauth/register"),
        revocation_endpoint: format!("{issuer}/oauth/revoke"),
        issuer,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        id_token_signing_alg_values_supported: ["ES256"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        revocation_endpoint_auth_methods_supported: ["none"],
        scopes_supported: ALL_SCOPES,
        client_id_metadata_document_supported: true,
    }
}

pub fn resource_metadata(issuer: &str) -> ResourceMetadata {
    let issuer = issuer.trim_end_matches('/').to_string();
    ResourceMetadata {
        resource: issuer.clone(),
        authorization_servers: [issuer],
        bearer_methods_supported: ["header"],
        scopes_supported: ALL_SCOPES,
    }
}

/// `WWW-Authenticate` header value for 401 responses (RFC 9728 §5.1 / RFC 6750 §3).
pub fn www_authenticate(issuer: &str, scope: Option<&str>) -> String {
    let issuer = issuer.trim_end_matches('/');
    let mut value =
        format!("Bearer resource_metadata=\"{issuer}/.well-known/oauth-protected-resource\"");
    if let Some(scope) = scope.filter(|scope| !scope.is_empty()) {
        value.push_str(&format!(", scope=\"{scope}\""));
    }
    value
}

/// `WWW-Authenticate` header value for 403 `insufficient_scope` responses (RFC 6750 §3.1).
pub fn insufficient_scope(issuer: &str, scope: &str) -> String {
    let issuer = issuer.trim_end_matches('/');
    format!(
        "Bearer error=\"insufficient_scope\", scope=\"{scope}\", \
         resource_metadata=\"{issuer}/.well-known/oauth-protected-resource\""
    )
}
