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

/// Unified streaming response for all backends.
pub struct InferenceStream {
    prefix: std::collections::VecDeque<ResponseEvent>,
    inner: InferenceStreamInner,
    metadata: InferenceStreamMetadataHandle,
    cancel: Option<CancelFn>,
}

enum InferenceStreamInner {
    /// Local orchard stream.
    Local(mpsc::Receiver<ResponseEvent>),

    /// Cloud stream mapped into ResponseEvent.
    Cloud(mpsc::UnboundedReceiver<Result<ResponseEvent, InferenceError>>),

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
        }
    }

    pub fn from_local_with_cancel(rx: mpsc::Receiver<ResponseEvent>, cancel: CancelFn) -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Local(rx),
            metadata: InferenceStreamMetadataHandle::default(),
            cancel: Some(cancel),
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
        }
    }

    /// Create an empty stream (used for error cases).
    pub fn empty() -> Self {
        Self {
            prefix: std::collections::VecDeque::new(),
            inner: InferenceStreamInner::Empty,
            metadata: InferenceStreamMetadataHandle::default(),
            cancel: None,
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

    /// Get the next event from the stream.
    pub async fn next(&mut self) -> Option<Result<ResponseEvent, InferenceError>> {
        if let Some(buffered) = self.prefix.pop_front() {
            return Some(Ok(buffered));
        }
        match &mut self.inner {
            InferenceStreamInner::Local(rx) => rx.recv().await.map(Ok),
            InferenceStreamInner::Cloud(rx) => rx.recv().await,
            InferenceStreamInner::Empty => None,
        }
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
        let mut failed_response_id: Option<String> = None;
        let outcome = tokio::time::timeout(open_timeout, async {
            while let Some(item) = self.next().await {
                let event = item?;
                match event {
                    ResponseEvent::ResponseFailed(e) => {
                        failed_response_id = Some(e.response.id);
                    }
                    ResponseEvent::Error(err) => {
                        return Err(InferenceError::from_stream_error(
                            &err.error.error_type,
                            err.error.message,
                        ));
                    }
                    ResponseEvent::Done if failed_response_id.is_some() => {
                        let id = failed_response_id.take().unwrap_or_default();
                        return Err(InferenceError::from_stream_error(
                            "response_failed",
                            format!("Upstream response {id} failed before output"),
                        ));
                    }
                    other => {
                        buffered.push_back(other);
                        return Ok(());
                    }
                }
            }
            if let Some(id) = failed_response_id {
                return Err(InferenceError::from_stream_error(
                    "response_failed",
                    format!("Upstream response {id} failed before output"),
                ));
            }
            Ok(())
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
    pub async fn collect(mut self) -> Result<ResponseObject, InferenceError> {
        let mut terminal_snapshot: Option<ResponseSnapshot> = None;
        let mut terminal_status: Option<OutputStatus> = None;
        let mut stream_error: Option<StreamErrorEvent> = None;

        while let Some(result) = self.next().await {
            let event = result?;
            match event {
                ResponseEvent::ResponseCompleted(e) => {
                    terminal_status = Some(OutputStatus::Completed);
                    terminal_snapshot = Some(e.response);
                }
                ResponseEvent::ResponseIncomplete(e) => {
                    terminal_status = Some(OutputStatus::Incomplete);
                    terminal_snapshot = Some(e.response);
                }
                ResponseEvent::ResponseFailed(e) => {
                    terminal_status = Some(OutputStatus::Failed);
                    terminal_snapshot = Some(e.response);
                }
                ResponseEvent::Error(e) => {
                    stream_error = Some(e);
                }
                ResponseEvent::Done => break,
                _ => {}
            }
        }

        let Some(snapshot) = terminal_snapshot else {
            if let Some(err) = stream_error {
                return Err(InferenceError::from_stream_error(
                    &err.error.error_type,
                    err.error.message,
                ));
            }
            return Err(InferenceError::StreamParse(
                "Stream ended without terminal response snapshot".to_string(),
            ));
        };

        let error = if matches!(terminal_status, Some(OutputStatus::Failed)) {
            Some(match stream_error {
                Some(err) => ResponseError {
                    code: err.error.error_type,
                    message: err.error.message,
                },
                None => ResponseError {
                    code: "response_failed".to_string(),
                    message: "Response failed".to_string(),
                },
            })
        } else {
            None
        };

        Ok(snapshot_to_object(snapshot, error))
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
        if let Some(buffered) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(buffered)));
        }
        match &mut self.inner {
            InferenceStreamInner::Local(rx) => match Pin::new(rx).poll_recv(cx) {
                Poll::Ready(Some(event)) => Poll::Ready(Some(Ok(event))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            InferenceStreamInner::Cloud(rx) => Pin::new(rx).poll_recv(cx),
            InferenceStreamInner::Empty => Poll::Ready(None),
        }
    }
}
