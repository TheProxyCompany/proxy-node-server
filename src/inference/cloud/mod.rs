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

pub struct ProxyCreditsStreamGuard {
    request_id: String,
    seat_token: Option<String>,
    origin_turn: Option<String>,
    usage_observed: bool,
    eof_reached: bool,
    read_error: bool,
}

impl ProxyCreditsStreamGuard {
    pub fn arm(seat_participant: Option<&str>, request_id: &str) -> Self {
        let seat_token = seat_participant.map(crate::inference::seat_usage::seat_token);
        let origin_turn =
            seat_participant.and_then(crate::inference::seat_usage::current_active_turn);
        crate::inference::seat_usage::record_credits_observation_with_turn(
            seat_token.as_deref(),
            request_id,
            origin_turn.as_deref(),
            crate::inference::seat_usage::CreditsStreamObservation::InFlight,
        );
        Self {
            request_id: request_id.to_owned(),
            seat_token,
            origin_turn,
            usage_observed: false,
            eof_reached: false,
            read_error: false,
        }
    }

    pub fn mark_usage(&mut self, input_tokens: u64, output_tokens: u64) {
        self.usage_observed = true;
        crate::inference::seat_usage::record_credits_observation_with_turn(
            self.seat_token.as_deref(),
            &self.request_id,
            self.origin_turn.as_deref(),
            crate::inference::seat_usage::CreditsStreamObservation::UsageObserved {
                input_tokens,
                output_tokens,
            },
        );
    }

    pub fn mark_eof(&mut self) {
        self.eof_reached = true;
    }

    pub fn mark_read_error(&mut self) {
        self.read_error = true;
    }
}

impl Drop for ProxyCreditsStreamGuard {
    fn drop(&mut self) {
        if self.usage_observed {
            return;
        }
        let final_obs = if self.read_error {
            crate::inference::seat_usage::CreditsStreamObservation::StreamReadError {
                output_chars: 0,
            }
        } else if self.eof_reached {
            crate::inference::seat_usage::CreditsStreamObservation::EndedWithoutUsage {
                output_chars: 0,
            }
        } else {
            crate::inference::seat_usage::CreditsStreamObservation::CancelledByClient {
                output_chars: 0,
            }
        };
        crate::inference::seat_usage::record_credits_observation_with_turn(
            self.seat_token.as_deref(),
            &self.request_id,
            self.origin_turn.as_deref(),
            final_obs,
        );
    }
}

pub async fn spawn_sse_parser<F, T>(
    response: Response,
    mut parser: F,
) -> mpsc::UnboundedReceiver<Result<T, InferenceError>>
where
    F: FnMut(&str, &str) -> Vec<Result<T, InferenceError>> + Send + 'static,
    T: Send + 'static,
{
    spawn_sse_parser_with_guard(response, None, move |event, data, _| parser(event, data)).await
}

pub async fn spawn_sse_parser_with_guard<F, T>(
    response: Response,
    mut credits_guard: Option<ProxyCreditsStreamGuard>,
    mut parser: F,
) -> mpsc::UnboundedReceiver<Result<T, InferenceError>>
where
    F: FnMut(&str, &str, Option<&mut ProxyCreditsStreamGuard>) -> Vec<Result<T, InferenceError>>
        + Send
        + 'static,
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
                                 events_emitted: &mut usize,
                                 credits_guard: Option<&mut ProxyCreditsStreamGuard>|
         -> bool {
            if line.is_empty() {
                *current_event_type = None;
                return true;
            }
            if let Some(event_data) = line.strip_prefix("event:") {
                *current_event_type = Some(event_data.trim().to_string());
            } else if let Some(data) = line.strip_prefix("data:") {
                let event_type = current_event_type.as_deref().unwrap_or("");
                for result in parser(event_type, data.trim_start(), credits_guard) {
                    *events_emitted += 1;
                    if tx.send(result).is_err() {
                        return false;
                    }
                }
            }
            true
        };

        loop {
            let chunk_result = tokio::select! {
                biased;
                _ = tx.closed() => return,
                chunk = stream.next() => match chunk {
                    Some(chunk) => chunk,
                    None => {
                        if let Some(guard) = credits_guard.as_mut() {
                            guard.mark_eof();
                        }
                        break;
                    },
                },
            };
            let chunk = match chunk_result {
                Ok(bytes) => bytes,
                Err(e) => {
                    if let Some(guard) = credits_guard.as_mut() {
                        guard.mark_read_error();
                    }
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
                if !dispatch_line(
                    &line,
                    &mut current_event_type,
                    &mut events_emitted,
                    credits_guard.as_mut(),
                ) {
                    return;
                }
            }
        }

        if !buffer.is_empty() {
            let trailing = String::from_utf8_lossy(&buffer).trim().to_string();
            if !trailing.is_empty()
                && !dispatch_line(
                    &trailing,
                    &mut current_event_type,
                    &mut events_emitted,
                    credits_guard.as_mut(),
                )
            {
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
    Usage(ProviderUsage),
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
    pub billed_cost_usd: Option<f64>,
    pub request_id: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: Option<u64>,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_usd: Option<f64>,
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
