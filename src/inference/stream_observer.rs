//! Consumer-boundary completion observation and structured SSE failure wire
//! extraction for `InferenceStream`.

use crate::inference::InferenceError;
use crate::inference::error::specific_error_code;
use crate::inference::responses_wire::ResponseEvent;
use crate::inference::stream::ResponseFrame;
use serde_json::Value;

/// Terminal outcome observed at the consumer boundary of an `InferenceStream`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamCompletionOutcome {
    /// Consumer observed a clean terminal frame (`ResponseCompleted`, `Done`,
    /// or clean EOF without error).
    Completed,
    /// Consumer observed an error frame or stream error.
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
        match item {
            Some(Ok(frame)) => match frame.event.as_ref() {
                Some(ResponseEvent::ResponseCompleted(_)) => {
                    self.settle(StreamCompletionOutcome::Completed);
                }
                Some(ResponseEvent::ResponseFailed(failed)) => {
                    let detail = extract_wire_error_detail(frame.wire.as_ref())
                        .map(|(code, msg)| {
                            if msg.is_empty() {
                                code
                            } else {
                                format!("{code}: {msg}")
                            }
                        })
                        .unwrap_or_else(|| {
                            format!("Upstream response {} failed", failed.response.id)
                        });
                    self.pending_failure = Some(detail);
                }
                Some(ResponseEvent::Error(err)) => {
                    let detail = if err.error.message.trim().is_empty() {
                        err.error.error_type.clone()
                    } else {
                        format!("{}: {}", err.error.error_type, err.error.message)
                    };
                    self.pending_failure = None;
                    self.settle(StreamCompletionOutcome::Failed(detail));
                }
                Some(ResponseEvent::Done) => {
                    if let Some(reason) = self.pending_failure.take() {
                        self.settle(StreamCompletionOutcome::Failed(reason));
                    } else {
                        self.settle(StreamCompletionOutcome::Completed);
                    }
                }
                _ => {}
            },
            Some(Err(err)) => {
                self.pending_failure = None;
                self.settle(StreamCompletionOutcome::Failed(err.to_string()));
            }
            None => {
                if let Some(reason) = self.pending_failure.take() {
                    self.settle(StreamCompletionOutcome::Failed(reason));
                } else {
                    self.settle(StreamCompletionOutcome::Completed);
                }
            }
        }
    }

    pub(crate) fn settle_on_drop(&mut self) {
        if let Some(reason) = self.pending_failure.take() {
            self.settle(StreamCompletionOutcome::Failed(reason));
        } else {
            self.settle(StreamCompletionOutcome::Disconnected);
        }
    }

    fn settle(&mut self, outcome: StreamCompletionOutcome) {
        if let Some(observer) = self.observer.take() {
            observer(outcome);
        }
    }
}

/// Extract a structured `(code_or_type, message)` pair from a raw SSE frame's
/// JSON payload, checking both nested `/response/error` and top-level `/error`.
pub(crate) fn extract_wire_error_detail(
    wire: Option<&(String, String)>,
) -> Option<(String, String)> {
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
