//! Cloud provider adapters for LLM inference.
//!
//! Each adapter handles:
//! - Request transformation to provider-specific format
//! - HTTP/SSE streaming
//! - Response parsing to typed Responses API events

#![allow(unused_imports)]
pub mod adapter;

pub mod chat_completions;
pub mod generate_content;
pub mod messages;
pub mod openai_compatible;
pub mod responses;

use crate::inference::responses_wire::{
    FunctionCallArgumentsDeltaEvent, FunctionCallArgumentsDoneEvent, IncompleteDetails,
    OutputFunctionCall, OutputItemAddedEvent, OutputItemDoneEvent, OutputMessage, OutputReasoning,
    OutputStatus, OutputTextDeltaEvent, OutputTextDoneEvent, ReasoningSummaryTextContent,
    ReasoningSummaryTextDeltaEvent, ReasoningSummaryTextDoneEvent, ResponseCompletedEvent,
    ResponseContentPart, ResponseCreatedEvent, ResponseEvent, ResponseFailedEvent,
    ResponseInProgressEvent, ResponseIncompleteEvent, ResponseOutputItem, ResponseSnapshot,
    ResponseUsage, StreamErrorDetail, StreamErrorEvent,
};
use crate::inference::{InferenceError, InferenceStream};
use chrono::Utc;
use futures::StreamExt;
use reqwest::Response;
use serde_json::Value;
use std::collections::BTreeMap;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::stream::{InferenceStreamMetadataHandle, TurnUsageExtras};

/// Parse SSE lines from a streaming response.
pub async fn spawn_sse_parser<F, T>(
    response: Response,
    mut parser: F,
) -> mpsc::UnboundedReceiver<Result<T, InferenceError>>
where
    F: FnMut(&str, &str) -> Vec<Result<T, InferenceError>> + Send + 'static,
    T: Send + 'static,
{
    spawn_sse_parser_until_eof(response, move |frame| match frame {
        Some((kind, data)) => parser(kind, data),
        None => Vec::new(),
    })
    .await
}

async fn spawn_sse_parser_until_eof<F, T>(
    response: Response,
    mut parser: F,
) -> mpsc::UnboundedReceiver<Result<T, InferenceError>>
where
    F: FnMut(Option<(&str, &str)>) -> Vec<Result<T, InferenceError>> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel();

    let status = response.status();
    tokio::spawn(async move {
        let started_at = std::time::Instant::now();
        let mut stream = response.bytes_stream();
        // Buffer raw bytes so multibyte UTF-8 codepoints split across HTTP chunks heal on `\n`.
        let mut buffer: Vec<u8> = Vec::new();
        let mut current_event_type: Option<String> = None;
        let mut bytes_received: usize = 0;
        let mut events_emitted: usize = 0;

        let mut dispatch_line = |line: &str,
                                 current_event_type: &mut Option<String>,
                                 events_emitted: &mut usize|
         -> bool {
            if line.is_empty() {
                *current_event_type = None;
                return true;
            }
            if let Some(event_data) = line.strip_prefix("event:") {
                *current_event_type = Some(event_data.trim().to_string());
            } else if let Some(data) = line.strip_prefix("data:") {
                let event_type = current_event_type.as_deref().unwrap_or("");
                for result in parser(Some((event_type, data.trim_start()))) {
                    *events_emitted += 1;
                    if tx.send(result).is_err() {
                        return false;
                    }
                }
            }
            true
        };

        // Bound idle time between upstream SSE chunks so a wedged provider
        // connection cannot hold local /inference/v1/* keepalives open forever.
        const UPSTREAM_SSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

        loop {
            let chunk_result = tokio::select! {
                biased;
                _ = tx.closed() => return,
                timed = tokio::time::timeout(UPSTREAM_SSE_IDLE_TIMEOUT, stream.next()) => match timed {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => break,
                    Err(_) => {
                        tracing::warn!(
                            status = status.as_u16(),
                            elapsed_ms = started_at.elapsed().as_millis() as u64,
                            idle_timeout_secs = UPSTREAM_SSE_IDLE_TIMEOUT.as_secs(),
                            bytes = bytes_received,
                            events = events_emitted,
                            "upstream SSE stream idle timeout"
                        );
                        let _ = tx.send(Err(InferenceError::Network(format!(
                            "upstream SSE stream stalled with no data for {}s",
                            UPSTREAM_SSE_IDLE_TIMEOUT.as_secs()
                        ))));
                        return;
                    }
                },
            };
            let chunk = match chunk_result {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::warn!(
                        status = status.as_u16(),
                        elapsed_ms = started_at.elapsed().as_millis() as u64,
                        bytes = bytes_received,
                        events = events_emitted,
                        error = %e,
                        "upstream SSE stream transport error"
                    );
                    let _ = tx.send(Err(InferenceError::Network(e.to_string())));
                    return;
                }
            };

            bytes_received += chunk.len();
            buffer.extend_from_slice(&chunk);

            while let Some(line) = take_complete_line(&mut buffer) {
                if !dispatch_line(&line, &mut current_event_type, &mut events_emitted) {
                    return;
                }
            }
        }

        if !buffer.is_empty() {
            let trailing = String::from_utf8_lossy(&buffer).trim().to_string();
            if !trailing.is_empty()
                && !dispatch_line(&trailing, &mut current_event_type, &mut events_emitted)
            {
                return;
            }
        }

        for result in parser(None) {
            events_emitted += 1;
            if tx.send(result).is_err() {
                return;
            }
        }

        if events_emitted == 0 {
            tracing::warn!(
                status = status.as_u16(),
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                bytes = bytes_received,
                "upstream SSE stream closed at EOF with zero parsed events"
            );
        }
    });

    rx
}

/// Drain one `\n`-terminated line from the byte buffer, keeping partial trailing bytes buffered.
pub fn take_complete_line(buffer: &mut Vec<u8>) -> Option<String> {
    let newline_pos = buffer.iter().position(|&b| b == b'\n')?;
    let line_bytes: Vec<u8> = buffer.drain(..=newline_pos).collect();
    Some(
        String::from_utf8_lossy(&line_bytes[..newline_pos])
            .trim()
            .to_string(),
    )
}

#[derive(Clone, Debug)]
pub enum ProviderFinishReason {
    Stop,
    Length,
    ToolUse,
    ContentFilter,
}

#[derive(Clone, Debug)]
pub enum ProviderChunk {
    Started,
    TextDelta(String),
    ReasoningDelta(String),
    ReasoningStart(Value),
    ReasoningMetadata(Value),
    ReasoningEnd,
    ToolCallStart {
        id: String,
        name: String,
        metadata: Option<Value>,
    },
    ToolCallDelta {
        id: String,
        input_json: String,
    },
    ToolCallEnd {
        id: String,
    },
    Done {
        usage: ProviderUsage,
        finish_reason: ProviderFinishReason,
    },
    Error {
        error_type: Option<String>,
        message: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProviderUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: Option<u64>,
    pub cache_read_input_tokens: Option<u64>,
    pub cache_creation_input_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_usd: Option<f64>,
}

impl ProviderUsage {
    pub(crate) fn reconcile_total_tokens(
        &mut self,
        explicit_total: Option<u64>,
        components_changed: bool,
        extra_total_tokens: u64,
    ) {
        if let Some(total) = explicit_total {
            self.total_tokens = Some(total);
        } else if components_changed || self.total_tokens.is_none() {
            self.total_tokens = Some(
                self.input_tokens
                    .saturating_add(self.output_tokens)
                    .saturating_add(extra_total_tokens),
            );
        }
    }
}

#[derive(Clone, Debug)]
pub struct MessageState {
    output_index: u32,
    item_id: String,
    text: String,
    completed: bool,
}

impl MessageState {
    fn to_item(&self) -> ResponseOutputItem {
        ResponseOutputItem::Message(OutputMessage {
            id: self.item_id.clone(),
            status: if self.completed {
                OutputStatus::Completed
            } else {
                OutputStatus::InProgress
            },
            role: "assistant".to_string(),
            content: if self.text.is_empty() {
                Vec::new()
            } else {
                vec![ResponseContentPart::output_text(self.text.clone())]
            },
        })
    }
}

#[derive(Clone, Debug)]
pub struct ToolCallState {
    output_index: u32,
    item_id: String,
    call_id: String,
    name: String,
    arguments: String,
    metadata: Option<Value>,
    completed: bool,
}

impl ToolCallState {
    fn to_item(&self) -> ResponseOutputItem {
        ResponseOutputItem::FunctionCall(OutputFunctionCall {
            namespace: None,
            id: Some(self.item_id.clone()),
            call_id: self.call_id.clone(),
            name: self.name.clone(),
            arguments: if self.completed {
                self.arguments.clone()
            } else {
                String::new()
            },
            metadata: self.metadata.clone(),
            status: Some(if self.completed {
                OutputStatus::Completed
            } else {
                OutputStatus::InProgress
            }),
        })
    }
}

#[derive(Clone, Debug)]
pub struct ReasoningState {
    provider_metadata: Option<Value>,
    output_index: u32,
    item_id: String,
    text: String,
    completed: bool,
}

impl ReasoningState {
    fn to_item(&self) -> ResponseOutputItem {
        ResponseOutputItem::Reasoning(OutputReasoning {
            id: self.item_id.clone(),
            status: if self.completed {
                OutputStatus::Completed
            } else {
                OutputStatus::InProgress
            },
            summary: if self.text.is_empty() {
                Vec::new()
            } else {
                vec![ReasoningSummaryTextContent {
                    content_type: "summary_text".to_string(),
                    text: self.text.clone(),
                }]
            },
            content: Vec::new(),
            encrypted_content: None,
            provider_metadata: self.provider_metadata.clone(),
        })
    }
}

pub use adapter::*;
