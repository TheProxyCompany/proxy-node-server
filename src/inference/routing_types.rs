//! Core inference routing types (`RouteKind`, `RouteAttempt`, `RouteFailure`, `RouteError`,
//! `FailoverPolicy`, `is_local_provider`).

use super::{InferenceError, ModelId};

pub fn is_local_provider(provider: &str) -> bool {
    matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "orchard" | "remote_orchard" | "ollama" | "lmstudio" | "llamacpp" | "vllm" | "mlxlm"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Local,
    ProxyCredits,
    ByokDirect,
    OpenRouter,
    OpenCodeGoSubscription,
}

impl RouteKind {
    pub fn auth_route(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::ProxyCredits => "proxy_credits",
            Self::ByokDirect | Self::OpenRouter => "byok",
            Self::OpenCodeGoSubscription => "harness",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RouteAttempt {
    pub kind: RouteKind,
    pub provider: String,
    pub model: ModelId,
}

impl RouteAttempt {
    pub fn label(&self) -> &str {
        self.provider.as_str()
    }
}

/// What one route answered when it failed, as the gateway reports it to its callers.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RouteFailure {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl RouteFailure {
    /// The route a stream opened on. It answered, so it has no status unless the stream breaks.
    pub fn opened(attempt: &RouteAttempt) -> Self {
        Self {
            provider: attempt.provider.clone(),
            kind: Some("stream_error".to_string()),
            status: None,
            error_type: None,
            code: None,
        }
    }

    pub fn new(attempt: &RouteAttempt, error: &InferenceError) -> Self {
        Self::from_error(attempt.provider.clone(), error)
    }

    pub fn from_error(provider: impl Into<String>, error: &InferenceError) -> Self {
        Self {
            provider: provider.into(),
            kind: Some(error.error_kind().to_string()),
            status: error.status_code(),
            error_type: error.api_error_type().map(str::to_string),
            code: error.api_error_code().map(str::to_string),
        }
    }
}

/// A route plan's last error, with every route that failed on the way in the order tried.
#[derive(Debug)]
pub struct RouteError {
    pub error: InferenceError,
    pub routes: Vec<RouteFailure>,
}

impl From<InferenceError> for RouteError {
    fn from(error: InferenceError) -> Self {
        Self {
            error,
            routes: Vec::new(),
        }
    }
}

impl From<RouteError> for InferenceError {
    fn from(failure: RouteError) -> Self {
        failure.error
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FailoverPolicy {
    pub max_retries: u32,
    pub backoff: fn(u32) -> std::time::Duration,
    pub failover_on_404: bool,
    pub deadline: std::time::Instant,
}

impl FailoverPolicy {
    pub fn no_retry(failover_on_404: bool) -> Self {
        Self {
            max_retries: 0,
            backoff: |_| std::time::Duration::ZERO,
            failover_on_404,
            deadline: std::time::Instant::now(),
        }
    }
}
