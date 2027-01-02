//! Client ID Metadata Document (CIMD) resolution and validation
//! (`draft-ietf-oauth-client-id-metadata-document`).
//!
//! When an authorization request carries an `https://` URL as `client_id`, the
//! server fetches that URL with strict SSRF defenses (DNS resolution check,
//! private/loopback/link-local IP rejection, pinned socket address, redirects
//! disabled, 5-second timeout, 32 KiB body cap), validates that the returned
//! document's `client_id` matches the requested URL verbatim and has a valid
//! `client_name` and `redirect_uris`, and caches the resulting [`Client`] into
//! the OAuth [`Store`](super::Store).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Deserialize;
use thiserror::Error;

use super::{Client, redirect_uri_is_allowed};

/// Maximum response body size for a Client ID Metadata Document (32 KiB).
pub const MAX_CIMD_BODY_BYTES: usize = 32 * 1024;
/// Maximum length of a CIMD `client_id` URL.
pub const MAX_CIMD_URL_LEN: usize = 2048;
/// HTTP fetch timeout for a Client ID Metadata Document (5 seconds).
pub const CIMD_FETCH_TIMEOUT_SECS: u64 = 5;
/// How long a cached CIMD client in `oauth_clients` is reused before refresh.
pub const CIMD_CACHE_TTL_SECS: u64 = 60 * 60;

/// Parsed JSON payload of a Client ID Metadata Document.
#[derive(Clone, Debug, Deserialize)]
pub struct CimdDocument {
    pub client_id: String,
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

/// Why a CIMD `client_id` could not be resolved or validated.
#[derive(Debug, Error)]
pub enum CimdError {
    #[error("invalid client_id URL: {0}")]
    InvalidUrl(String),
    #[error("client_id host is not allowed: {0}")]
    ForbiddenHost(String),
    #[error("could not fetch client metadata document: {0}")]
    Fetch(String),
    #[error("client metadata document is invalid: {0}")]
    InvalidDocument(String),
}

/// Whether `client_id` looks like an `https://` Client ID Metadata Document URL.
pub fn is_cimd_client_id(client_id: &str) -> bool {
    let trimmed = client_id.trim();
    trimmed.starts_with("https://") && trimmed.len() <= MAX_CIMD_URL_LEN
}

/// Extract the lowercase host of a CIMD `https://` `client_id`, if valid.
pub fn cimd_host(client_id: &str) -> Option<String> {
    let rest = client_id.trim().strip_prefix("https://")?;
    if rest.is_empty() || rest.contains('#') || rest.contains(char::is_whitespace) {
        return None;
    }
    let authority = rest.split(['/', '?']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
        .map_or(authority, |(host, _)| host);
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Validate a CIMD URL's syntactic rules before touching the network.
/// Returns `(host, port)` on success.
pub fn parse_cimd_url(client_id: &str) -> Result<(String, u16), CimdError> {
    let trimmed = client_id.trim();
    if trimmed != client_id {
        return Err(CimdError::InvalidUrl(
            "client_id must not have leading or trailing whitespace".to_string(),
        ));
    }
    if trimmed.len() > MAX_CIMD_URL_LEN {
        return Err(CimdError::InvalidUrl(
            "client_id URL exceeds maximum length".to_string(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(CimdError::InvalidUrl(
            "client_id must use the https scheme".to_string(),
        ));
    };
    if rest.contains('#') || rest.contains(char::is_whitespace) {
        return Err(CimdError::InvalidUrl(
            "client_id must not contain fragments or whitespace".to_string(),
        ));
    }
    let Some(slash_idx) = rest.find('/') else {
        return Err(CimdError::InvalidUrl(
            "client_id must include a non-empty path component".to_string(),
        ));
    };
    let authority = &rest[..slash_idx];
    let path_and_query = &rest[slash_idx..];
    let path = path_and_query.split('?').next().unwrap_or("");
    if path.is_empty() || path == "/" {
        return Err(CimdError::InvalidUrl(
            "client_id must include a non-root path component".to_string(),
        ));
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(CimdError::InvalidUrl(
            "client_id path must not contain dot segments".to_string(),
        ));
    }
    if authority.is_empty() || authority.contains('@') {
        return Err(CimdError::InvalidUrl(
            "client_id authority must not be empty or contain userinfo".to_string(),
        ));
    }
    let (host_raw, port) = if authority.starts_with('[') {
        return Err(CimdError::ForbiddenHost(
            "IP literal hosts are not allowed for client_id metadata documents".to_string(),
        ));
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| CimdError::InvalidUrl("invalid port in client_id".to_string()))?;
        (h, port)
    } else {
        (authority, 443)
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return Err(CimdError::ForbiddenHost(
            "IP literal hosts are not allowed for client_id metadata documents".to_string(),
        ));
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(CimdError::ForbiddenHost(format!(
            "{host} is a local or internal hostname"
        )));
    }
    Ok((host, port))
}

/// Returns `true` if `ip` is loopback, private, link-local, CGNAT, multicast,
/// broadcast, unspecified, or otherwise non-globally-routable.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (Shared Address Space / CGNAT / Tailscale)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 (IETF Protocol Assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (Benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (Reserved)
        || o[0] >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 (Unique Local Addresses)
        || (segs[0] & 0xfe00) == 0xfc00
        // fe80::/10 (Link-Local Unicast)
        || (segs[0] & 0xffc0) == 0xfe80
        // fec0::/10 (Deprecated Site-Local)
        || (segs[0] & 0xffc0) == 0xfec0
        // 2001:db8::/32 (Documentation)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        // 100::/64 (Discard-Only)
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
}

/// Validate a parsed [`CimdDocument`] against `requested_client_id` and build a
/// [`Client`] ready to cache in `oauth_clients`.
pub fn validate_cimd_document(
    requested_client_id: &str,
    doc: CimdDocument,
    now: u64,
) -> Result<Client, CimdError> {
    if doc.client_id != requested_client_id {
        return Err(CimdError::InvalidDocument(
            "document client_id does not match requested client_id".to_string(),
        ));
    }
    let name = doc
        .client_name
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CimdError::InvalidDocument("client_name is required in metadata document".to_string())
        })?;
    if name.chars().count() > 80 {
        return Err(CimdError::InvalidDocument(
            "client_name must be at most 80 characters".to_string(),
        ));
    }
    if doc.redirect_uris.is_empty() {
        return Err(CimdError::InvalidDocument(
            "redirect_uris must contain at least one URI".to_string(),
        ));
    }
    for uri in &doc.redirect_uris {
        if !redirect_uri_is_allowed(uri) {
            return Err(CimdError::InvalidDocument(format!(
                "redirect_uri {uri} is not an allowed https or loopback URI"
            )));
        }
    }
    if let Some(method) = doc.token_endpoint_auth_method.as_deref()
        && method != "none"
    {
        return Err(CimdError::InvalidDocument(format!(
            "unsupported token_endpoint_auth_method {method}; only \"none\" is supported"
        )));
    }
    Ok(Client {
        id: requested_client_id.to_string(),
        name,
        redirect_uris: doc.redirect_uris,
        registered_at: now,
    })
}

/// Fetch, SSRF-check, and validate a Client ID Metadata Document at `client_id`.
#[cfg(feature = "pull-http")]
pub async fn fetch_cimd(client_id: &str, now: u64) -> Result<Client, CimdError> {
    use std::net::SocketAddr;
    use std::time::Duration;

    use futures_util::StreamExt as _;

    let (host, port) = parse_cimd_url(client_id)?;

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(CIMD_FETCH_TIMEOUT_SECS),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| CimdError::Fetch("DNS lookup timed out".to_string()))?
    .map_err(|error| CimdError::Fetch(format!("DNS lookup failed: {error}")))?
    .collect();

    if addrs.is_empty() {
        return Err(CimdError::Fetch("DNS returned no addresses".to_string()));
    }
    for addr in &addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(CimdError::ForbiddenHost(format!(
                "{host} resolved to a non-public IP address"
            )));
        }
    }

    let pinned = addrs[0];
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(CIMD_FETCH_TIMEOUT_SECS))
        .resolve(&host, pinned)
        .build()
        .map_err(|error| CimdError::Fetch(format!("could not build HTTP client: {error}")))?;

    let response = http
        .get(client_id)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|error| CimdError::Fetch(error.to_string()))?;

    if !response.status().is_success() {
        return Err(CimdError::Fetch(format!(
            "metadata endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }
    if let Some(len) = response.content_length()
        && len as usize > MAX_CIMD_BODY_BYTES
    {
        return Err(CimdError::InvalidDocument(format!(
            "metadata document exceeds {MAX_CIMD_BODY_BYTES} bytes"
        )));
    }

    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| CimdError::Fetch(error.to_string()))?;
        if body.len().saturating_add(chunk.len()) > MAX_CIMD_BODY_BYTES {
            return Err(CimdError::InvalidDocument(format!(
                "metadata document exceeds {MAX_CIMD_BODY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    let doc: CimdDocument = serde_json::from_slice(&body)
        .map_err(|error| CimdError::InvalidDocument(format!("invalid JSON: {error}")))?;
    validate_cimd_document(client_id, doc, now)
}
