//! Unified streaming response wrapper.

use crate::inference::InferenceError;
use crate::inference::responses_wire::{
    OutputStatus, ResponseError, ResponseEvent, ResponseObject, ResponseSnapshot, StreamErrorEvent,
};
use futures::Stream;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::mpsc;

pub use crate::inference::responses_wire::TurnUsageExtras;
pub use crate::inference::stream_observer::StreamCompletionOutcome;
use crate::inference::stream_observer::{
    MISSING_TERMINAL, StreamCompletionTracker, failure_detail,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InferenceStreamTurnMetadata {
    pub auth_route: Option<String>,
    pub usage_extras: TurnUsageExtras,
}

#[derive(Clone, Default)]
pub struct InferenceStreamMetadataHandle(Arc<Mutex<InferenceStreamTurnMetadata>>);

pub type CancelFuture = Pin<Box<dyn Future<Output = Result<(), InferenceError>> + Send>>;
pub type CancelFn = Arc<dyn Fn() -> CancelFuture + Send + Sync>;

impl InferenceStreamMetadataHandle {
    fn lock(&self) -> std::sync::MutexGuard<'_, InferenceStreamTurnMetadata> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_auth_route(&self, auth_route: impl Into<String>) {
        self.lock().auth_route = Some(auth_route.into());
    }

    pub fn set_usage_extras(&self, usage_extras: TurnUsageExtras) {
        self.lock().usage_extras = usage_extras;
    }
}

pub struct ResponseFrame {
    pub event: Option<ResponseEvent>,
    pub wire: Option<(String, String)>,
}
impl From<ResponseEvent> for ResponseFrame {
    fn from(event: ResponseEvent) -> Self {
        Self {
            event: Some(event),
            wire: None,
        }
    }
}

/// Unified streaming response for all backends.
pub struct InferenceStream {
    prefix: std::collections::VecDeque<ResponseFrame>,
    inner: InferenceStreamInner,
    metadata: InferenceStreamMetadataHandle,
    cancel: Option<CancelFn>,
    completion: StreamCompletionTracker,
}

enum InferenceStreamInner {
    /// Local orchard stream.
    Local(mpsc::Receiver<ResponseEvent>),

    /// Cloud stream mapped into ResponseEvent.
    Cloud(mpsc::UnboundedReceiver<Result<ResponseEvent, InferenceError>>),

    Responses(mpsc::UnboundedReceiver<Result<ResponseFrame, InferenceError>>),

    /// Empty stream (for errors during setup).
    Empty,
}

impl InferenceStream {
    /// Create from a local orchard response receiver.
    pub fn from_local(rx: mpsc::Receiver<ResponseEvent>) -> Self {
        Self::from_local_with_metadata(rx, InferenceStreamMetadataHandle::default())
    }

    pub fn from_local_with_metadata(
        rx: mpsc::Receiver<ResponseEvent>,
        metadata: InferenceStreamMetadataHandle,
    ) -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Local(rx),
            metadata,
            cancel: None,
            completion: StreamCompletionTracker::default(),
        }
    }

    pub fn from_local_with_cancel(rx: mpsc::Receiver<ResponseEvent>, cancel: CancelFn) -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Local(rx),
            metadata: InferenceStreamMetadataHandle::default(),
            cancel: Some(cancel),
            completion: StreamCompletionTracker::default(),
        }
    }

    /// Create from a cloud event channel.
    pub fn from_channel(
        rx: mpsc::UnboundedReceiver<Result<ResponseEvent, InferenceError>>,
    ) -> Self {
        Self::from_channel_with_metadata(rx, InferenceStreamMetadataHandle::default())
    }

    pub fn from_channel_with_metadata(
        rx: mpsc::UnboundedReceiver<Result<ResponseEvent, InferenceError>>,
        metadata: InferenceStreamMetadataHandle,
    ) -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Cloud(rx),
            metadata,
            cancel: None,
            completion: StreamCompletionTracker::default(),
        }
    }

    /// Create an empty stream (used for error cases).
    pub fn empty() -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Empty,
            metadata: InferenceStreamMetadataHandle::default(),
            cancel: None,
            completion: StreamCompletionTracker::default(),
        }
    }

    pub fn metadata_handle(&self) -> InferenceStreamMetadataHandle {
        self.metadata.clone()
    }

    /// Take the cancel hook, leaving the stream itself un-cancellable. Used
    /// by transports that need to fire the cancel from a drop guard when the
    /// consumer disconnects mid-stream.
    pub fn take_cancel(&mut self) -> Option<CancelFn> {
        self.cancel.take()
    }

    /// Attach a cancel hook to a channel-backed stream.
    pub fn with_cancel(mut self, cancel: CancelFn) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Observe the terminal outcome at the consumer boundary (at most once,
    /// either when the consumer reads the terminal frame or on `Drop`).
    pub fn with_completion_observer(
        mut self,
        observer: impl FnOnce(StreamCompletionOutcome) + Send + 'static,
    ) -> Self {
        self.completion.set_observer(Box::new(observer));
        self
    }

    /// Get the next event from the stream.
    pub async fn next(&mut self) -> Option<Result<ResponseEvent, InferenceError>> {
        futures::StreamExt::next(self).await
    }

    pub fn from_responses(
        rx: mpsc::UnboundedReceiver<Result<ResponseFrame, InferenceError>>,
        metadata: InferenceStreamMetadataHandle,
    ) -> Self {
        Self {
            inner: InferenceStreamInner::Responses(rx),
            prefix: Default::default(),
            metadata,
            cancel: None,
            completion: StreamCompletionTracker::default(),
        }
    }

    pub async fn next_frame(&mut self) -> Option<Result<ResponseFrame, InferenceError>> {
        futures::future::poll_fn(|cx| self.poll_frame(cx)).await
    }

    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ResponseFrame, InferenceError>>> {
        let poll = if let Some(frame) = self.prefix.pop_front() {
            Poll::Ready(Some(Ok(frame)))
        } else {
            match &mut self.inner {
                InferenceStreamInner::Local(rx) => {
                    rx.poll_recv(cx).map(|v| v.map(|e| Ok(e.into())))
                }
                InferenceStreamInner::Cloud(rx) => {
                    rx.poll_recv(cx).map(|v| v.map(|e| e.map(Into::into)))
                }
                InferenceStreamInner::Responses(rx) => rx.poll_recv(cx),
                InferenceStreamInner::Empty => Poll::Ready(None),
            }
        };
        if let Poll::Ready(ref item) = poll {
            self.completion.observe_frame(item);
        }
        poll
    }

    /// Wait for the first upstream event before committing the stream to a
    /// caller, buffering it so zero events are lost. Once upstream emits
    /// `ResponseCreated`, `ResponseInProgress`, or any output event, the
    /// request is accepted and committed (never cancelled or double-billed).
    /// If upstream fails or times out before accepting, cancels the stream
    /// and returns the classified error for route failover.
    pub async fn preflight_before_first_byte(
        &mut self,
        open_timeout: std::time::Duration,
    ) -> Result<(), InferenceError> {
        let mut buffered = std::collections::VecDeque::new();
        let mut failed_detail: Option<(String, String)> = None;
        let outcome = tokio::time::timeout(open_timeout, async {
            while let Some(item) = self.next_frame().await {
                let frame = item?;
                match frame.event.as_ref() {
                    None => {
                        buffered.push_back(frame);
                    }
                    Some(ResponseEvent::ResponseFailed(e)) => {
                        failed_detail =
                            Some(failure_detail(e, frame.wire.as_ref()).unwrap_or_else(|| {
                                (
                                    "response_failed".to_string(),
                                    format!(
                                        "Upstream response {} failed before output",
                                        e.response.id
                                    ),
                                )
                            }));
                    }
                    Some(ResponseEvent::Error(err)) => {
                        return Err(InferenceError::from_stream_error(
                            &err.error.error_type,
                            err.error.message.clone(),
                        ));
                    }
                    Some(ResponseEvent::Done) => {
                        if let Some((code, msg)) = failed_detail.take() {
                            return Err(InferenceError::from_stream_error(&code, msg));
                        }
                        return Err(InferenceError::StreamParse(
                            "Upstream stream ended before emitting a response event".to_string(),
                        ));
                    }
                    Some(_) => {
                        buffered.push_back(frame);
                        return Ok(());
                    }
                }
            }
            if let Some((code, msg)) = failed_detail {
                return Err(InferenceError::from_stream_error(&code, msg));
            }
            Err(InferenceError::StreamParse(
                "Upstream stream ended before emitting a response event".to_string(),
            ))
        })
        .await;

        match outcome {
            Ok(Ok(())) => {
                self.prefix = buffered;
                Ok(())
            }
            Ok(Err(err)) => {
                if let Some(cancel) = self.take_cancel() {
                    let _ = cancel().await;
                }
                Err(err)
            }
            Err(_) => {
                if let Some(cancel) = self.take_cancel() {
                    let _ = cancel().await;
                }
                Err(InferenceError::ApiError {
                    status: 504,
                    code: Some("preflight_timeout".to_string()),
                    message: "Upstream stream timed out before first byte".to_string(),
                })
            }
        }
    }

    /// Collect all events into a complete ResponseObject.
    pub async fn collect(self) -> Result<ResponseObject, InferenceError> {
        self.collect_with_wire().await.map(|(response, _)| response)
    }

    pub async fn collect_with_wire(
        mut self,
    ) -> Result<(ResponseObject, Option<serde_json::Value>), InferenceError> {
        let mut wire = None;
        let mut accepted = false;
        let mut terminal_snapshot: Option<ResponseSnapshot> = None;
        let mut terminal_status: Option<OutputStatus> = None;
        let mut stream_error: Option<StreamErrorEvent> = None;
        let mut failed_wire_error: Option<(String, String)> = None;

        while let Some(result) = self.next_frame().await {
            let frame = result?;
            let Some(event) = frame.event else {
                continue;
            };
            if let ResponseEvent::ResponseFailed(failed) = &event {
                failed_wire_error = failure_detail(failed, frame.wire.as_ref());
            }
            if matches!(
                event,
                ResponseEvent::ResponseCompleted(_)
                    | ResponseEvent::ResponseFailed(_)
                    | ResponseEvent::ResponseIncomplete(_)
            ) && let Some((_, raw)) = frame.wire
            {
                wire = match serde_json::from_str::<serde_json::Value>(&raw) {
                    Ok(mut value) => value
                        .as_object_mut()
                        .and_then(|obj| obj.remove("response"))
                        .filter(serde_json::Value::is_object),
                    Err(err) if matches!(event, ResponseEvent::ResponseFailed(_)) => {
                        return Err(InferenceError::StreamParse(err.to_string()));
                    }
                    Err(_) => None,
                };
            }
            match event {
                ResponseEvent::ResponseCompleted(e) => {
                    accepted = true;
                    terminal_status = Some(OutputStatus::Completed);
                    terminal_snapshot = Some(e.response);
                    break;
                }
                ResponseEvent::ResponseIncomplete(e) => {
                    accepted = true;
                    terminal_status = Some(OutputStatus::Incomplete);
                    terminal_snapshot = Some(e.response);
                    break;
                }
                ResponseEvent::ResponseFailed(e) => {
                    terminal_status = Some(OutputStatus::Failed);
                    terminal_snapshot = Some(e.response);
                    if failed_wire_error.is_some() || stream_error.is_some() {
                        break;
                    }
                }
                ResponseEvent::Error(e) => {
                    stream_error = Some(e);
                    if terminal_status == Some(OutputStatus::Failed) {
                        break;
                    }
                }
                ResponseEvent::Done => break,
                _ => {
                    accepted = true;
                }
            }
        }

        let Some(snapshot) = terminal_snapshot else {
            if let Some(err) = stream_error {
                return Err(InferenceError::from_stream_error(
                    &err.error.error_type,
                    err.error.message,
                ));
            }
            return Err(InferenceError::StreamParse(MISSING_TERMINAL.into()));
        };

        let error = if matches!(terminal_status, Some(OutputStatus::Failed)) {
            let err = match stream_error {
                Some(err) => ResponseError {
                    code: err.error.error_type,
                    message: err.error.message,
                },
                None => match failed_wire_error {
                    Some((code, message)) => ResponseError { code, message },
                    None => ResponseError {
                        code: "response_failed".to_string(),
                        message: format!("Upstream response {} failed before output", snapshot.id),
                    },
                },
            };
            if !accepted {
                return Err(InferenceError::from_stream_error(&err.code, err.message));
            }
            Some(if err.message.contains("failed before output") {
                ResponseError {
                    code: err.code,
                    message: "Response failed".to_string(),
                }
            } else {
                err
            })
        } else {
            None
        };

        Ok((snapshot_to_object(snapshot, error), wire))
    }
}

fn snapshot_to_object(snapshot: ResponseSnapshot, error: Option<ResponseError>) -> ResponseObject {
    ResponseObject {
        id: snapshot.id,
        object: snapshot.object,
        created_at: snapshot.created_at,
        completed_at: snapshot.completed_at,
        status: snapshot.status,
        incomplete_details: snapshot.incomplete_details,
        error,
        model: snapshot.model,
        output: snapshot.output,
        usage: snapshot.usage,
        metadata: None,
        parallel_tool_calls: false,
        temperature: None,
        top_p: None,
        presence_penalty: None,
        frequency_penalty: None,
        top_k: None,
        min_p: None,
        instructions: None,
        max_output_tokens: None,
        top_logprobs: None,
        tool_choice: None,
        tools: Vec::new(),
        max_tool_calls: None,
        min_tool_calls: None,
        text: None,
        stop_token_id: snapshot.stop_token_id,
        stop_token: snapshot.stop_token,
        generation: snapshot.generation,
    }
}

impl Stream for InferenceStream {
    type Item = Result<ResponseEvent, InferenceError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match std::task::ready!(self.poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Some(event) = frame.event {
                        return Poll::Ready(Some(Ok(event)));
                    }
                }
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                None => return Poll::Ready(None),
            }
        }
    }
}

impl Drop for InferenceStream {
    fn drop(&mut self) {
        self.completion.settle_on_drop();
    }
}
