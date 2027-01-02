//! Cross-platform `/inference/v1/*` HTTP backend trait (`InferenceHttpBackend`).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use serde_json::Value;

use crate::inference::responses_wire::ResponseObject;
use crate::inference::routing_types::{RouteAttempt, RouteError, RouteFailure};
use crate::inference::{ApiFormat, InferenceError, InferenceRequest, InferenceStream, ModelId};

#[derive(Clone, Debug)]
pub struct ReadyModel {
    pub requested_id: String,
    pub model: ModelId,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ModelResolution {
    Ready(ReadyModel),
    Pending {
        canonical_id: String,
        status: &'static str,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelStatusPayload {
    pub model_id: String,
    pub state: String,
    pub error: Option<String>,
    pub progress: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedModel {
    pub id: String,
    pub state: String,
    pub source: String,
    pub hf_repo: String,
    pub canonical_id: String,
    pub model_path: String,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, thiserror::Error, Clone)]
pub enum BackendError {
    #[error("{0}")]
    InvalidModel(String),
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    ModelFailed(String),
    #[error("{0}")]
    BackendUnavailable(String),
    #[error("{0}")]
    Internal(String),
    #[error("{1}")]
    Status(StatusCode, String),
    /// A gateway or firewall blocked the request before it reached a provider.
    #[error("Blocked by gateway firewall: {0}")]
    GatewayBlocked(String),
    /// A prompt exceeds the memory guard ceiling and was never submitted.
    #[error(
        "The prompt is too large for this model: {prompt_tokens} tokens exceeds the memory guard limit of {limit_tokens} tokens. Shorten the prompt or raise ORCHARD_PROMPT_LIMIT_TOKENS."
    )]
    PromptTooLarge {
        prompt_tokens: usize,
        limit_tokens: usize,
    },
    /// A route plan's last error, with every route that failed on the way in the order tried.
    #[error("{0}")]
    Routed(Box<BackendError>, Vec<RouteFailure>),
}

impl BackendError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidModel(_) | Self::InvalidRequest(_) | Self::PromptTooLarge { .. } => {
                StatusCode::BAD_REQUEST
            }
            Self::ModelFailed(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::BackendUnavailable(_) => StatusCode::BAD_GATEWAY,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Status(status, _) => *status,
            Self::GatewayBlocked(_) => StatusCode::FORBIDDEN,
            Self::Routed(error, _) => error.status_code(),
        }
    }

    pub fn sse_status_code(&self) -> Option<StatusCode> {
        match self {
            Self::Internal(_) => None,
            Self::Routed(error, _) => error.sse_status_code(),
            _ => Some(self.status_code()),
        }
    }

    pub fn routes(&self) -> &[RouteFailure] {
        match self {
            Self::Routed(_, routes) => routes,
            _ => &[],
        }
    }
}

impl From<RouteError> for BackendError {
    fn from(failure: RouteError) -> Self {
        let error = Self::from(failure.error);
        if failure.routes.is_empty() {
            return error;
        }
        Self::Routed(Box::new(error), failure.routes)
    }
}

impl From<InferenceError> for BackendError {
    fn from(err: InferenceError) -> Self {
        if let InferenceError::GatewayBlocked { message } = err {
            return Self::GatewayBlocked(message);
        }
        if let InferenceError::PromptTooLarge {
            prompt_tokens,
            limit_tokens,
        } = &err
        {
            return Self::PromptTooLarge {
                prompt_tokens: *prompt_tokens,
                limit_tokens: *limit_tokens,
            };
        }
        if let Some(status) = err
            .status_code()
            .and_then(|code| StatusCode::from_u16(code).ok())
        {
            return Self::Status(status, err.to_string());
        }
        match err {
            InferenceError::InvalidRequest(message) => Self::InvalidRequest(message),
            InferenceError::BackendUnavailable(message)
            | InferenceError::StreamParse(message)
            | InferenceError::Network(message)
            | InferenceError::Connect(message) => Self::BackendUnavailable(message),
            InferenceError::Internal(message) => Self::Internal(message),
            InferenceError::Cancelled => Self::BackendUnavailable("Request cancelled".to_string()),
            other => Self::Status(StatusCode::BAD_GATEWAY, other.to_string()),
        }
    }
}

#[async_trait]
pub trait InferenceHttpBackend: Send + Sync {
    async fn resolve_model(
        &self,
        requested_model: &str,
        default_api_format: ApiFormat,
    ) -> Result<ModelResolution, BackendError>;

    async fn resolve_model_for_seat(
        &self,
        requested_model: &str,
        default_api_format: ApiFormat,
        _seat_participant: Option<&str>,
    ) -> Result<ModelResolution, BackendError> {
        self.resolve_model(requested_model, default_api_format)
            .await
    }

    fn record_seat_wire_composition(
        &self,
        _seat_participant: Option<&str>,
        _request: &InferenceRequest,
    ) {
    }

    fn seat_explicit_proxy_credits(
        &self,
        _seat_participant: Option<&str>,
    ) -> Result<Option<bool>, BackendError> {
        Ok(None)
    }

    fn remember_video_route(&self, _video_id: &str, _attempt: &RouteAttempt) {}
    fn lookup_video_route(&self, _video_id: &str) -> Option<RouteAttempt> {
        None
    }
    fn forget_video_route(&self, _video_id: &str) {}

    fn extra_routes(&self, _state: Arc<super::InferenceHttpState>) -> Router {
        Router::new()
    }

    async fn complete(&self, request: InferenceRequest) -> Result<ResponseObject, BackendError>;
    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, BackendError>;
    async fn embed_batch(
        &self,
        model: &ReadyModel,
        inputs: Vec<String>,
    ) -> Result<Vec<Vec<f32>>, BackendError>;
    async fn tokenize(
        &self,
        model: &ReadyModel,
        input: super::tokenize::TokenizeInput,
    ) -> Result<super::tokenize::TokenizeResponse, BackendError> {
        let _ = (model, input);
        Err(BackendError::InvalidRequest(
            "Tokenization is not supported by this backend.".to_string(),
        ))
    }
    async fn detokenize(
        &self,
        model: &ReadyModel,
        tokens: Vec<i64>,
    ) -> Result<String, BackendError> {
        let _ = (model, tokens);
        Err(BackendError::InvalidRequest(
            "Tokenization is not supported by this backend.".to_string(),
        ))
    }
    async fn model_status(&self, model_id: &str) -> Result<ModelStatusPayload, BackendError>;
    async fn list_models(&self) -> Result<Vec<ListedModel>, BackendError>;
    async fn list_gemini_models(&self) -> Result<Vec<ListedModel>, BackendError> {
        self.list_models().await
    }
}
