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
            message: message.unwrap_or(body),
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

    pub(crate) fn from_status_error(
        status: u16,
        code: Option<&str>,
        message: String,
        provider: &str,
    ) -> Self {
        let code = code.map(str::trim).filter(|code| !code.is_empty());
        if code
            .is_some_and(|code| Self::normalize_error_code(code) == "openrouter_in_flight_budget")
        {
            return Self::RateLimited { message };
        }
        let throttle = status == 429;
        if status == 402
            || code.and_then(Self::sse_status_from_error_type) == Some(402)
            || (matches!(status, 403 | 429)
                && Self::has_quota_or_billing_message(&message, throttle))
        {
            return Self::InsufficientQuota {
                provider: provider.to_string(),
                message,
            };
        }
        if throttle {
            return Self::RateLimited { message };
        }
        let parsed_type = code.map(str::to_string);
        Self::ApiError {
            status,
            error_type: parsed_type.clone(),
            code: parsed_type,
            message,
        }
    }

    pub fn from_stream_error(error_type: &str, message: String) -> Self {
        let code = error_type.trim();
        if let Some(status) = Self::sse_status_from_error_type(code) {
            return Self::from_status_error(status, Some(code), message, "provider");
        }
        let normalized = format!("{error_type} {message}").to_ascii_lowercase();
        if Self::has_quota_or_billing_message(&message, true)
            || Self::has_quota_or_billing_message(&normalized, true)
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
        {
            return Self::BackendUnavailable(message);
        }
        if normalized.contains("per minute")
            || normalized.contains("per-minute")
            || normalized.contains("requests per day")
            || normalized.contains("daily request limit")
            || normalized.contains("daily limit")
        {
            return Self::RateLimited { message };
        }
        Self::Internal(message)
    }

    pub fn stream_error_status(error_type: &str, message: &str) -> Option<u16> {
        Self::from_stream_error(error_type, message.to_owned()).status_code()
    }

    pub(crate) fn has_quota_or_billing_message(message: &str, throttle: bool) -> bool {
        let message = message.to_ascii_lowercase();
        let standalone_billing = message.trim_matches(|ch: char| {
            ch.is_ascii_whitespace() || matches!(ch, '.' | '!' | '"' | '\'')
        }) == "billing";
        standalone_billing
            || message.contains("insufficient_quota")
            || message.contains("key limit exceeded")
            || message.contains("spend limit")
            || message.contains("insufficient credits")
            || message.contains("credits exhausted")
            || message.contains("no credits remaining")
            || message.contains("credit balance is too low")
            || message.contains("exceeded your current quota")
            || message.contains("billing hard limit")
            || message.contains("billing limit exceeded")
            || message.contains("billing error")
            || message.contains("billing is not active")
            || message.contains("payment required")
            || (!throttle
                && (message.contains("quota")
                    || message.contains("credit")
                    || message.contains("billing")))
    }

    pub(crate) fn normalize_error_code(error_type: &str) -> String {
        error_type
            .trim()
            .split(|ch: char| ch.is_ascii_whitespace() || ch == '-' || ch == '_')
            .filter(|part| !part.is_empty())
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>()
            .join("_")
    }

    /// Map a structured provider stream error code/type to an HTTP status without scanning prose.
    pub fn sse_status_from_error_type(error_type: &str) -> Option<u16> {
        let code = Self::normalize_error_code(error_type);
        if let Ok(num) = code.parse::<u16>()
            && (400..=599).contains(&num)
        {
            return Some(num);
        }
        match code.as_str() {
            "authentication"
            | "authentication_error"
            | "invalid_api_key"
            | "api_key_invalid"
            | "unauthorized"
            | "unauthenticated" => Some(401),
            "insufficient_quota"
            | "billing"
            | "billing_hard_limit"
            | "billing_hard_limit_reached"
            | "billing_limit_exceeded"
            | "billing_error"
            | "billing_is_not_active"
            | "billing_not_active"
            | "payment_required"
            | "insufficient_credits"
            | "credits_exhausted"
            | "no_credits_remaining"
            | "credit_balance_is_too_low"
            | "credit_balance_too_low"
            | "exceeded_your_current_quota"
            | "key_limit_exceeded"
            | "spend_limit"
            | "spend_limit_exceeded"
            | "openrouter_key_limit"
            | "openrouter_credits"
            | "openrouter_workspace_budget"
            | "openrouter_guardrail_budget" => Some(402),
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
            | "resource_exhausted"
            | "openrouter_in_flight_budget" => Some(429),
            "bad_gateway"
            | "provider_unavailable"
            | "upstream_unavailable"
            | "inference_upstream_unavailable" => Some(502),
            "server_error"
            | "service_unavailable"
            | "overloaded"
            | "overloaded_error"
            | "provider_overloaded"
            | "unavailable"
            | "model_failed" => Some(503),
            "gateway_timeout" | "deadline_exceeded" | "preflight_timeout" | "timeout" => Some(504),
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

pub(crate) const ERROR_CODE_FIELDS: &[&str] = &["/code", "/type", "/metadata/provider_code"];

pub(crate) fn envelope_error_message(envelope: &Value) -> Option<&str> {
    ["/error/message", "/message", "/error"]
        .into_iter()
        .filter_map(|path| envelope.pointer(path)?.as_str())
        .map(str::trim)
        .find(|message| !message.is_empty())
}

pub(crate) fn envelope_error_type(envelope: &Value, error_fields: &[&str]) -> Option<String> {
    ranked_error_type(&[
        (&envelope["error"], error_fields),
        (envelope, ERROR_CODE_FIELDS),
    ])
}

pub(crate) fn stream_error_type(error: &Value, fields: &[&str]) -> Option<String> {
    ranked_error_type(&[(error, fields)])
}

pub(crate) fn ranked_error_type(layers: &[(&Value, &[&str])]) -> Option<String> {
    let codes = || {
        layers.iter().flat_map(|(value, fields)| {
            let value = *value;
            fields
                .iter()
                .copied()
                .chain(["/error_type", "/metadata/error_type"])
                .filter_map(move |path| specific_error_code(value.pointer(path)?))
        })
    };
    if let Some(code) =
        codes().find(|code| InferenceError::sse_status_from_error_type(code) == Some(401))
    {
        return Some(code);
    }
    if let Some(source) = layers
        .iter()
        .filter_map(|(value, _)| value.pointer("/metadata/limit_source")?.as_str())
        .map(|source| source.trim().to_ascii_lowercase())
        .find(|source| {
            InferenceError::normalize_error_code(source) == "openrouter_in_flight_budget"
                || InferenceError::sse_status_from_error_type(source) == Some(402)
        })
    {
        return Some(source);
    }
    let mut recognized = None;
    let mut generic_server_error = None;
    let mut first_code = None;
    for code in codes() {
        match InferenceError::sse_status_from_error_type(&code) {
            Some(402) => return Some(code),
            Some(_) if code.eq_ignore_ascii_case("server_error") => {
                generic_server_error.get_or_insert(code)
            }
            Some(_) => recognized.get_or_insert(code),
            None => first_code.get_or_insert(code),
        };
    }
    recognized.or(generic_server_error).or(first_code)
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
