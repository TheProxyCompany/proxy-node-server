//! Consumer-boundary completion observation and structured SSE failure wire
//! extraction for `InferenceStream`.

use crate::inference::InferenceError;
use crate::inference::error::specific_error_code;
use crate::inference::responses_wire::{ResponseEvent, ResponseFailedEvent};
use crate::inference::stream::ResponseFrame;
use serde_json::Value;

/// Terminal outcome observed at the consumer boundary of an `InferenceStream`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamCompletionOutcome {
    /// Consumer read the completed response snapshot.
    Completed,
    /// Response failed, was incomplete, or ended without a terminal snapshot.
    Failed(String),
    /// Stream was dropped before the consumer read any terminal frame.
    Disconnected,
}

pub(crate) type CompletionObserver = Box<dyn FnOnce(StreamCompletionOutcome) + Send + 'static>;

/// Tracks consumer-side stream progress so an attached observer fires at most
/// once, either on the terminal frame the consumer reads or in `Drop`.
#[derive(Default)]
pub(crate) struct StreamCompletionTracker {
    observer: Option<CompletionObserver>,
    pending_failure: Option<String>,
}

impl StreamCompletionTracker {
    pub(crate) fn set_observer(&mut self, observer: CompletionObserver) {
        self.observer = Some(observer);
    }

    pub(crate) fn observe_frame(&mut self, item: &Option<Result<ResponseFrame, InferenceError>>) {
        if self.observer.is_none() {
            return;
        }
        let outcome = match item {
            Some(Ok(frame)) => match frame.event.as_ref() {
                Some(ResponseEvent::ResponseCompleted(_)) => StreamCompletionOutcome::Completed,
                Some(ResponseEvent::ResponseIncomplete(incomplete)) => {
                    let detail = incomplete
                        .response
                        .incomplete_details
                        .as_ref()
                        .map(|details| format!("incomplete: {}", details.reason))
                        .unwrap_or_else(|| "incomplete".to_string());
                    StreamCompletionOutcome::Failed(detail)
                }
                Some(ResponseEvent::ResponseFailed(failed)) => {
                    let Some((code, message)) = failure_detail(failed, frame.wire.as_ref()) else {
                        self.pending_failure =
                            Some(format!("Upstream response {} failed", failed.response.id));
                        return;
                    };
                    StreamCompletionOutcome::Failed(if message.is_empty() {
                        code
                    } else {
                        format!("{code}: {message}")
                    })
                }
                Some(ResponseEvent::Error(err)) => {
                    let detail = if err.error.message.trim().is_empty() {
                        err.error.error_type.clone()
                    } else {
                        format!("{}: {}", err.error.error_type, err.error.message)
                    };
                    StreamCompletionOutcome::Failed(detail)
                }
                Some(ResponseEvent::Done) => self.end_without_detail(),
                _ => return,
            },
            Some(Err(err)) => StreamCompletionOutcome::Failed(err.to_string()),
            None => self.end_without_detail(),
        };
        self.settle(outcome);
    }

    fn end_without_detail(&mut self) -> StreamCompletionOutcome {
        StreamCompletionOutcome::Failed(
            self.pending_failure
                .take()
                .unwrap_or_else(|| MISSING_TERMINAL.into()),
        )
    }

    pub(crate) fn settle_on_drop(&mut self) {
        let outcome = self.pending_failure.take().map_or(
            StreamCompletionOutcome::Disconnected,
            StreamCompletionOutcome::Failed,
        );
        self.settle(outcome);
    }

    fn settle(&mut self, outcome: StreamCompletionOutcome) {
        if let Some(observer) = self.observer.take() {
            self.pending_failure = None;
            observer(outcome);
        }
    }
}

pub(crate) const MISSING_TERMINAL: &str = "Stream ended without terminal response snapshot";

pub(crate) fn failure_detail(
    failed: &ResponseFailedEvent,
    wire: Option<&(String, String)>,
) -> Option<(String, String)> {
    if let Some(error) = &failed.error {
        return Some((error.error_type.clone(), error.message.clone()));
    }
    let (_, raw) = wire?;
    let json: Value = serde_json::from_str(raw).ok()?;
    extract_error_object_detail(&json)
}

/// Extract `(code_or_type, message)` from a parsed JSON SSE payload's
/// `/response/error` or top-level `/error` object.
pub(crate) fn extract_error_object_detail(json: &Value) -> Option<(String, String)> {
    let error = json
        .pointer("/response/error")
        .filter(|v| v.is_object())
        .or_else(|| json.get("error").filter(|v| v.is_object()))?;
    let error_type = error
        .get("code")
        .and_then(specific_error_code)
        .or_else(|| error.get("type").and_then(specific_error_code));
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if error_type.is_none() && message.is_none() {
        return None;
    }
    Some((
        error_type.unwrap_or_else(|| "response_failed".to_string()),
        message.unwrap_or("Upstream response failed").to_string(),
    ))
}
