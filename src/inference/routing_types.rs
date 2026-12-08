//! Core inference routing types (`RouteKind`, `RouteAttempt`, `FailoverPolicy`, `is_local_provider`).

use super::ModelId;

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
}

impl RouteKind {
    pub fn auth_route(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::ProxyCredits => "proxy_credits",
            Self::ByokDirect | Self::OpenRouter => "byok",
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
