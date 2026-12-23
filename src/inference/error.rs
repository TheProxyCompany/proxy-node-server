//! Inference-specific errors.

use serde_json::Value;
use thiserror::Error;

/// Errors that can occur during inference operations.
#[derive(Error, Debug)]
pub enum InferenceError {
    /// No credentials configured for the backend
    #[error("No API key configured for {0}")]
    NoCredentials(String),

    /// No direct BYOK key or Proxy proxy credits are available. Carries the
    /// provider keys that would have served the request (`anthropic`, or
    /// `anthropic or openrouter` when the model has a fallback route), so the
    /// person learns which key this Mac is missing. Provider keys live in
    /// each Mac's own Keychain and never travel between Macs, so a new Mac
    /// at the same address starts without them. The message keeps its
    /// leading words: the app matches on them to show its keys card.
    #[error("No API key or credits available: {0}")]
    NoApiKeyOrCreditsAvailable(String),

    /// Backend not available (e.g., local PIE not running)
    #[error("{0}")]
    BackendUnavailable(String),

    /// API error from cloud provider
    #[error("API error: {status} - {message}")]
    ApiError {
        status: u16,
        error_type: Option<String>,
        code: Option<String>,
        message: String,
    },

    /// Rate limited by cloud provider
    #[error("Rate limited: {message}")]
    RateLimited { message: String },

    /// Billing/quota exhausted at provider.
    #[error("Insufficient quota for {provider}: {message} (check billing/quota)")]
    InsufficientQuota { provider: String, message: String },

    /// Network error
    #[error("Network error: {0}")]
    Network(String),

    /// The connection was never made, so no part of the request reached the server.
    #[error("Network error: {0}")]
    Connect(String),

    /// Invalid request
    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    /// Stream parsing error
    #[error("Failed to parse stream: {0}")]
    StreamParse(String),

    /// Request was cancelled
    #[error("Request cancelled")]
    Cancelled,

    /// Internal error
    #[error("Internal error: {0}")]
    Internal(String),
}

impl InferenceError {
    /// Build an API error from a provider response body while preserving the structured error code.
    pub fn api_error_from_body(status: u16, body: String) -> Self {
        let (error_type, code, message) = parse_provider_error_body(&body);
        Self::ApiError {
            status,
            error_type,
            code,
            message: message.unwrap_or_else(|| summarize_fallback_error_body(&body)),
        }
    }

    pub fn api_error_type(&self) -> Option<&str> {
        match self {
            Self::ApiError { error_type, .. } => error_type.as_deref(),
            _ => None,
        }
    }

    pub fn api_error_code(&self) -> Option<&str> {
        match self {
            Self::ApiError { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    pub fn error_kind(&self) -> &'static str {
        match self {
            Self::NoCredentials(_) | Self::NoApiKeyOrCreditsAvailable(_) => "auth",
            Self::BackendUnavailable(_) => "backend_unavailable",
            Self::ApiError { status, .. } => match status {
                401 | 403 => "auth",
                402 => "insufficient_quota",
                408 | 504 => "timeout",
                429 => "rate_limit",
                _ => "api_error",
            },
            Self::RateLimited { .. } => "rate_limit",
            Self::InsufficientQuota { .. } => "insufficient_quota",
            Self::Network(msg) if msg == "Request timed out" => "timeout",
            Self::Network(_) => "network",
            Self::Connect(_) => "connect",
            Self::InvalidRequest(_) => "invalid_request",
            Self::StreamParse(_) => "stream_error",
            Self::Cancelled | Self::Internal(_) => "internal",
        }
    }

    pub fn from_stream_error(error_type: &str, message: String) -> Self {
        if let Some(status) = Self::sse_status_from_error_type(error_type) {
            let trimmed = error_type.trim();
            let parsed_type = (!trimmed.is_empty()).then(|| trimmed.to_string());
            return match status {
                402 => Self::InsufficientQuota {
                    provider: "provider".to_string(),
                    message,
                },
                429 => Self::RateLimited { message },
                _ => Self::ApiError {
                    status,
                    error_type: parsed_type.clone(),
                    code: parsed_type,
                    message,
                },
            };
        }
        let normalized = format!("{error_type} {message}").to_ascii_lowercase();
        if normalized.contains("insufficient_quota")
            || normalized.contains("no credits remaining")
            || normalized.contains("exceeded your current quota")
            || normalized.contains("credit balance is too low")
            || normalized.contains("billing_hard_limit")
        {
            return Self::InsufficientQuota {
                provider: "provider".to_string(),
                message,
            };
        }
        if normalized.contains("too many requests")
            || normalized.contains("rate_limit")
            || normalized.contains("rate limit")
            || normalized.contains("rate-limit")
            || normalized.contains("resource_exhausted")
            || error_type.trim() == "429"
        {
            return Self::RateLimited { message };
        }
        if normalized.contains("authentication_error")
            || normalized.contains("invalid_api_key")
            || normalized.contains("api_key_invalid")
            || normalized.contains("api key not valid")
            || normalized.contains("unauthorized")
            || normalized.contains("permission_denied")
        {
            let trimmed = error_type.trim();
            let parsed_type = (!trimmed.is_empty()).then(|| trimmed.to_string());
            return Self::ApiError {
                status: 401,
                error_type: parsed_type.clone(),
                code: parsed_type,
                message,
            };
        }
        if normalized.contains("overloaded")
            || normalized.contains("server_error")
            || normalized.contains("service_unavailable")
            || normalized.contains("service unavailable")
            || normalized.contains("service is currently unavailable")
            || normalized.contains("temporarily unavailable")
            || normalized.contains("bad_gateway")
            || normalized.contains("gateway_timeout")
            || normalized.contains("upstream_unavailable")
            || normalized.contains("upstream stream closed unexpectedly")
            || normalized.contains("provider returned error")
            || matches!(error_type.trim(), "502" | "503" | "504" | "529")
        {
            return Self::BackendUnavailable(message);
        }
        Self::Internal(message)
    }

    /// Map a structured provider stream error code/type to an HTTP status without scanning prose.
    pub fn sse_status_from_error_type(error_type: &str) -> Option<u16> {
        let code = error_type.trim().to_ascii_lowercase();
        if let Ok(num) = code.parse::<u16>()
            && (400..=599).contains(&num)
        {
            return Some(num);
        }
        match code.as_str() {
            "authentication_error"
            | "invalid_api_key"
            | "api_key_invalid"
            | "unauthorized"
            | "unauthenticated" => Some(401),
            "insufficient_quota"
            | "billing_hard_limit"
            | "billing_hard_limit_reached"
            | "billing_error"
            | "payment_required" => Some(402),
            "permission_denied" | "forbidden" => Some(403),
            "context_length_exceeded"
            | "request_too_large"
            | "invalid_argument"
            | "invalid_prompt"
            | "invalid_request_error"
            | "invalid_request" => Some(400),
            "rate_limit_error"
            | "rate_limit_exceeded"
            | "too_many_requests"
            | "resource_exhausted" => Some(429),
            "bad_gateway" | "upstream_unavailable" | "inference_upstream_unavailable" => Some(502),
            "server_error"
            | "service_unavailable"
            | "overloaded"
            | "overloaded_error"
            | "unavailable"
            | "model_failed" => Some(503),
            "gateway_timeout" | "deadline_exceeded" | "preflight_timeout" => Some(504),
            _ => None,
        }
    }

    /// Whether an HTTP status represents a transient upstream outage or rate limit.
    pub fn is_transient_status(status: u16) -> bool {
        matches!(status, 408 | 429 | 500..=599)
    }

    /// Whether this error is retryable.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. }
                | Self::Network(_)
                | Self::Connect(_)
                | Self::BackendUnavailable(_)
        ) || matches!(self, Self::ApiError { status, .. } if Self::is_transient_status(*status))
    }

    /// HTTP status code, if this error originated from an API response.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::ApiError { status, .. } => Some(*status),
            Self::InsufficientQuota { .. } => Some(402),
            Self::RateLimited { .. } => Some(429),
            Self::NoApiKeyOrCreditsAvailable(_) | Self::NoCredentials(_) => Some(401),
            _ => None,
        }
    }
}

fn parse_provider_error_body(body: &str) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(json) = serde_json::from_str::<Value>(body) else {
        return (None, None, None);
    };
    let error = json.get("error");
    let error_type = error
        .and_then(|err| err.get("type"))
        .or_else(|| {
            error
                .filter(|err| err.get("code").is_some_and(Value::is_number))
                .and_then(|err| err.get("status"))
        })
        .or_else(|| json.get("type"))
        .and_then(specific_error_code);
    // The billing service names its code in `error` itself, or, in the Gemini envelope whose
    // `code` is the HTTP status, in `error.message`.
    let named = error.and_then(machine_slug).or_else(|| {
        error
            .filter(|err| err.get("code").is_some_and(Value::is_number))
            .and_then(|err| err.get("message"))
            .and_then(machine_slug)
    });
    let code = error
        .and_then(|err| err.get("code"))
        .or_else(|| error.and_then(|err| err.get("type")))
        .or_else(|| json.get("code"))
        .or_else(|| json.get("type"))
        .and_then(error_key_value);
    let code = named.or(code);
    let message = error
        .and_then(|err| err.get("message"))
        .and_then(|value| value.as_str())
        .or_else(|| json.get("message").and_then(|value| value.as_str()))
        .or_else(|| json.get("error").and_then(|value| value.as_str()))
        .map(|value| value.to_string())
        .map(|message| match error.and_then(provider_error_detail) {
            Some(detail) if !message.contains(&detail) => format!("{message} ({detail})"),
            _ => message,
        });
    (error_type, code, message)
}

const PROVIDER_ERROR_DETAIL_MAX_CHARS: usize = 600;

/// Upstream provider detail from an OpenRouter-style error envelope:
/// `error.metadata.raw` is the verbatim upstream body, `error.metadata
/// .provider_name` names the upstream provider. Generic wrappers like
/// "Provider returned error" are useless without it.
pub fn provider_error_detail(error: &Value) -> Option<String> {
    let metadata = error.get("metadata")?;
    let raw = metadata
        .get("raw")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|raw| !raw.is_empty())?;
    let raw: String = raw.chars().take(PROVIDER_ERROR_DETAIL_MAX_CHARS).collect();
    match metadata
        .get("provider_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(provider_name) => Some(format!("{provider_name}: {raw}")),
        None => Some(raw),
    }
}

/// A code such as `model_not_eligible`, as opposed to a sentence written for a person.
fn machine_slug(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    let is_slug = text.contains('_')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    is_slug.then(|| text.to_string())
}

fn error_key_value(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.trim().is_empty() => Some(value.trim().to_string()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

pub fn specific_error_code(value: &Value) -> Option<String> {
    error_key_value(value).filter(|code| !code.eq_ignore_ascii_case("error"))
}

impl From<reqwest::Error> for InferenceError {
    fn from(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            Self::Network("Request timed out".into())
        } else if err.is_connect() {
            Self::Connect("Connection failed".into())
        } else {
            // reqwest prints the request URL, and Google's carries the API
            // key in its query string. This text reaches logs and callers.
            Self::Network(err.without_url().to_string())
        }
    }
}

impl From<serde_json::Error> for InferenceError {
    fn from(err: serde_json::Error) -> Self {
        Self::StreamParse(err.to_string())
    }
}

pub fn no_api_key_or_credits_detail(missing: &str, has_credits_identity: bool) -> String {
    if has_credits_identity {
        format!(
            "this Mac has no {missing} key, and Proxy Credits are off for this seat. \
             Add the key in Proxy's Keys section on this Mac, or turn on Proxy Credits"
        )
    } else {
        format!(
            "this Mac has no {missing} key, and no proxy.ing address is authorized on this Mac. \
             Add the key in Proxy's Keys section on this Mac, or claim or authorize your proxy.ing address to use Proxy Credits"
        )
    }
}

/// Summarize a non-JSON provider/gateway error body so raw multi-kilobyte HTML
/// pages (such as Cloudflare WAF 403 or reverse-proxy 502/503 responses) never
/// flood structured logs or UI error messages.
fn summarize_fallback_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if looks_like_html(trimmed) {
        let title = extract_html_tag_text(trimmed, "title");
        let heading = extract_html_tag_text(trimmed, "h1");
        let summary = match (title, heading) {
            (Some(title), Some(heading))
                if !title
                    .to_ascii_lowercase()
                    .contains(&heading.to_ascii_lowercase()) =>
            {
                format!("HTML error page: {title} ({heading})")
            }
            (Some(title), _) => format!("HTML error page: {title}"),
            (None, Some(heading)) => format!("HTML error page: {heading}"),
            (None, None) => "HTML error response".to_string(),
        };
        return truncate_error_text(&summary, PROVIDER_ERROR_DETAIL_MAX_CHARS);
    }

    if !body.contains(['\n', '\r']) && body.chars().count() <= PROVIDER_ERROR_DETAIL_MAX_CHARS {
        return body.to_string();
    }

    let collapsed = collapse_whitespace(trimmed);
    truncate_error_text(&collapsed, PROVIDER_ERROR_DETAIL_MAX_CHARS)
}

fn looks_like_html(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || (lower.starts_with('<') && (lower.contains("</html>") || lower.contains("<title")))
}

fn extract_html_tag_text(html: &str, tag: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open_prefix = format!("<{tag}");
    let mut search_from = 0usize;
    let open_end = loop {
        let rel = lower.get(search_from..)?.find(&open_prefix)?;
        let tag_start = search_from + rel;
        let after_name = tag_start + open_prefix.len();
        let next_byte = lower.as_bytes().get(after_name).copied();
        if matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
            let gt_rel = lower.get(after_name..)?.find('>')?;
            break after_name + gt_rel + 1;
        }
        search_from = after_name;
    };
    let close_tag = format!("</{tag}");
    let close_rel = lower.get(open_end..)?.find(&close_tag)?;
    let inner = &html[open_end..open_end + close_rel];
    let stripped = strip_html_tags(inner);
    let collapsed = collapse_whitespace(&stripped);
    (!collapsed.is_empty()).then_some(collapsed)
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_error_text(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_error_from_body_summarizes_cloudflare_html_block_page() {
        let html = r#"<!DOCTYPE html>
<!--[if lt IE 7]> <html class="no-js ie6 oldie" lang="en-US"> <![endif]-->
<html class="no-js" lang="en-US">
<head>
<title>Attention Required! | Cloudflare</title>
<style>body{margin:0;padding:0}</style>
</head>
<body>
  <h1 data-translate="block_headline">Sorry, you have been blocked</h1>
  <h2>You are unable to access theproxycompany.com</h2>
</body>
</html>"#;

        let err = InferenceError::api_error_from_body(403, html.to_string());
        match err {
            InferenceError::ApiError {
                status,
                error_type,
                code,
                message,
            } => {
                assert_eq!(status, 403);
                assert_eq!(error_type, None);
                assert_eq!(code, None);
                assert_eq!(
                    message,
                    "HTML error page: Attention Required! | Cloudflare (Sorry, you have been blocked)"
                );
                assert!(!message.contains('\n'));
                assert!(!message.contains("<!DOCTYPE"));
            }
            other => panic!("expected ApiError, got {other:?}"),
        }
    }

    #[test]
    fn api_error_from_body_summarizes_title_only_and_bare_html_pages() {
        let nginx = "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center></body></html>";
        let err = InferenceError::api_error_from_body(502, nginx.to_string());
        assert_eq!(
            err.to_string(),
            "API error: 502 - HTML error page: 502 Bad Gateway"
        );

        let bare = "<html><body>upstream blocked</body></html>";
        let err = InferenceError::api_error_from_body(503, bare.to_string());
        assert_eq!(err.to_string(), "API error: 503 - HTML error response");
    }

    #[test]
    fn api_error_from_body_preserves_short_plain_text_and_bounds_long_multiline_text() {
        let short = InferenceError::api_error_from_body(402, "Insufficient credits".to_string());
        assert_eq!(short.to_string(), "API error: 402 - Insufficient credits");

        let long_body = format!("line one\n{}\nline three", "x".repeat(800));
        let bounded = InferenceError::api_error_from_body(500, long_body);
        let msg = bounded.to_string();
        assert!(!msg.contains('\n'));
        assert!(msg.ends_with("..."));
        assert!(msg.len() < 650);
    }

    #[test]
    fn api_error_from_body_preserves_structured_json_errors() {
        let json = r#"{"error":{"type":"rate_limit_error","code":"too_many_requests","message":"Slow down"}}"#;
        let err = InferenceError::api_error_from_body(429, json.to_string());
        match err {
            InferenceError::ApiError {
                status,
                error_type,
                code,
                message,
            } => {
                assert_eq!(status, 429);
                assert_eq!(error_type.as_deref(), Some("rate_limit_error"));
                assert_eq!(code.as_deref(), Some("too_many_requests"));
                assert_eq!(message, "Slow down");
            }
            other => panic!("expected ApiError, got {other:?}"),
        }
    }
}
