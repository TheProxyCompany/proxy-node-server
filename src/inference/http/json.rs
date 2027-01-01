use crate::inference::stream::CancelFn;
use axum::extract::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{
    IntoResponse, Response,
    sse::{Event, KeepAlive, Sse},
};
use futures::Stream;
use futures::future::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::time::Duration;

use super::BackendError;
use crate::inference::routing_types::RouteFailure;

pub fn json_detail_response(status: StatusCode, detail: impl Serialize) -> Response {
    (status, Json(json!({ "detail": detail }))).into_response()
}

/// Name the route a failed model call ended on, that route's code, and every route tried in
/// order. An error no route was tried for is left as it is.
pub fn name_routes(error: &mut Value, routes: &[RouteFailure]) {
    let Some(last) = routes.last() else {
        return;
    };
    error["provider"] = json!(last.provider);
    error["routes"] = json!(routes);
    if let Some(error_type) = &last.error_type {
        error["error_type"] = json!(error_type);
    }
    if let Some(code) = &last.code {
        error["code"] = json!(code);
    }
}

pub fn parse_json_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, Response>
where
    T: DeserializeOwned,
{
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(JsonRejection::JsonSyntaxError(err)) => Err(json_detail_response(
            StatusCode::BAD_REQUEST,
            err.body_text(),
        )),
        Err(JsonRejection::JsonDataError(err)) => Err(json_detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            err.body_text(),
        )),
        Err(JsonRejection::MissingJsonContentType(err)) => Err(json_detail_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            err.body_text(),
        )),
        Err(other) => Err(json_detail_response(
            StatusCode::BAD_REQUEST,
            other.body_text(),
        )),
    }
}

pub fn sse_json_event(
    event_type: &str,
    payload: &impl Serialize,
) -> Result<Event, serde_json::Error> {
    Ok(Event::default()
        .event(event_type)
        .data(serde_json::to_string(payload)?))
}

pub fn sse_data_event(data: &str) -> Event {
    Event::default().data(data)
}

/// Maximum time a streaming HTTP handler waits for upstream stream setup before
/// flushing HTTP 200 SSE headers and keepalives so clients do not hit idle read
/// timeouts during long prefill or failover waits.
pub const STREAM_OPEN_HEADER_GRACE: Duration = Duration::from_secs(5);

pub enum StreamOpen<T> {
    Open(T),
    StillOpening(BoxFuture<'static, Result<T, BackendError>>),
}

impl<T> StreamOpen<T> {
    pub async fn finish(self) -> Result<T, BackendError> {
        match self {
            Self::Open(ready) => Ok(ready),
            Self::StillOpening(pending) => pending.await,
        }
    }
}

pub async fn open_stream_within_header_grace<T>(
    mut open: BoxFuture<'static, Result<T, BackendError>>,
    route: &'static str,
    model: &str,
) -> Result<StreamOpen<T>, BackendError> {
    tokio::select! {
        biased;
        result = &mut open => result.map(StreamOpen::Open),
        _ = tokio::time::sleep(STREAM_OPEN_HEADER_GRACE) => {
            tracing::debug!(
                model = %model,
                route,
                grace_ms = STREAM_OPEN_HEADER_GRACE.as_millis() as u64,
                "streaming open exceeded header grace; flushing SSE keepalives while waiting for upstream"
            );
            Ok(StreamOpen::StillOpening(open))
        }
    }
}

pub fn stream_error_kind(error: &BackendError) -> &'static str {
    match error {
        BackendError::Routed(error, _) => stream_error_kind(error),
        BackendError::Status(status, _) if *status == StatusCode::TOO_MANY_REQUESTS => {
            "rate_limit_error"
        }
        BackendError::Status(status, message)
            if *status == StatusCode::FORBIDDEN
                && (message.contains("model_not_eligible")
                    || message.contains("proxy_billing_error")) =>
        {
            "model_not_eligible"
        }
        BackendError::Status(status, _)
            if *status == StatusCode::UNAUTHORIZED || *status == StatusCode::FORBIDDEN =>
        {
            "authentication_error"
        }
        BackendError::InvalidModel(_) | BackendError::InvalidRequest(_) => "invalid_request_error",
        BackendError::Status(status, _) if status.is_client_error() => "invalid_request_error",
        BackendError::ModelFailed(_)
        | BackendError::BackendUnavailable(_)
        | BackendError::Internal(_)
        | BackendError::Status(_, _) => "api_error",
    }
}

/// Cancels this exact backend request when its HTTP owner is abandoned during
/// setup or streaming. Natural stream completion disarms first.
pub struct CancelOnDisconnect(Option<CancelFn>);

impl CancelOnDisconnect {
    pub fn new(cancel: Option<CancelFn>) -> Self {
        Self(cancel)
    }

    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDisconnect {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            tokio::spawn(async move {
                if let Err(error) = cancel().await {
                    tracing::warn!(%error, "failed to cancel generation after client disconnect");
                }
            });
        }
    }
}

pub fn boxed_sse<S>(stream: S) -> impl axum::response::IntoResponse
where
    S: Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    // Let streaming clients observe cancellation while the model is prefilling.
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_millis(250)))
}
