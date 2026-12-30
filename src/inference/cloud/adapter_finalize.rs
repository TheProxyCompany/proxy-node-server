//! Item finalization, terminal completion/failure, and snapshot assembly for `ResponseEventAdapter`.

#![allow(unused_imports)]
use super::*;

impl ResponseEventAdapter {
    pub(super) fn finalize_all_items(&mut self) -> Vec<ResponseEvent> {
        let mut events = self.finalize_message();
        events.extend(self.finalize_reasoning());
        let keys = self.tool_calls.keys().cloned().collect::<Vec<_>>();
        for key in keys {
            events.extend(self.finalize_tool_call(&key));
        }
        events
    }

    pub(super) fn on_done(
        &mut self,
        usage: ProviderUsage,
        finish_reason: ProviderFinishReason,
    ) -> Vec<ResponseEvent> {
        let input_tokens = usage.input_tokens;
        let output_tokens = usage.output_tokens;
        let total_tokens = usage
            .total_tokens
            .unwrap_or_else(|| input_tokens.saturating_add(output_tokens));
        self.usage = Some(ResponseUsage {
            input_tokens: to_u32_saturating(input_tokens),
            output_tokens: to_u32_saturating(output_tokens),
            total_tokens: to_u32_saturating(total_tokens),
            input_tokens_details: (usage.cache_read_input_tokens > 0).then(|| {
                crate::inference::responses_wire::InputTokensDetails {
                    cached_tokens: to_u32_saturating(usage.cache_read_input_tokens),
                }
            }),
            output_tokens_details: (usage.reasoning_tokens > 0).then(|| {
                crate::inference::responses_wire::OutputTokensDetails {
                    reasoning_tokens: to_u32_saturating(usage.reasoning_tokens),
                }
            }),
        });
        self.metadata.set_usage_extras(TurnUsageExtras {
            cache_creation_input_tokens: to_u32_saturating(usage.cache_creation_input_tokens),
            cost_usd: usage.cost_usd,
            model_context_window: None,
            ..TurnUsageExtras::default()
        });

        let mut events = self.finalize_all_items();
        self.completed_at = Some(Utc::now().timestamp());
        let incomplete_reason = match finish_reason {
            ProviderFinishReason::Length => Some("max_output_tokens"),
            ProviderFinishReason::ContentFilter => Some("content_filter"),
            ProviderFinishReason::MalformedFunctionCall => Some("malformed_function_call"),
            ProviderFinishReason::Stop | ProviderFinishReason::ToolUse => None,
        };
        if let Some(reason) = incomplete_reason {
            self.status = OutputStatus::Incomplete;
            self.incomplete_details = Some(IncompleteDetails {
                reason: reason.to_string(),
            });
            events.push(ResponseEvent::ResponseIncomplete(ResponseIncompleteEvent {
                sequence_number: self.next_sequence_number(),
                response: self.snapshot(),
            }));
        } else {
            self.status = OutputStatus::Completed;
            events.push(ResponseEvent::ResponseCompleted(ResponseCompletedEvent {
                sequence_number: self.next_sequence_number(),
                response: self.snapshot(),
            }));
        }

        events.push(ResponseEvent::Done);
        self.terminal_emitted = true;
        events
    }

    pub(super) fn on_error_with_type(
        &mut self,
        error_type: &str,
        message: String,
    ) -> Vec<ResponseEvent> {
        let mut events = self.finalize_all_items();
        self.status = OutputStatus::Failed;
        self.completed_at = Some(Utc::now().timestamp());
        events.push(ResponseEvent::ResponseFailed(ResponseFailedEvent {
            sequence_number: self.next_sequence_number(),
            response: self.snapshot(),
        }));
        events.push(ResponseEvent::Error(StreamErrorEvent {
            sequence_number: self.next_sequence_number(),
            error: StreamErrorDetail {
                message,
                error_type: error_type.to_string(),
            },
        }));
        events.push(ResponseEvent::Done);
        self.terminal_emitted = true;
        events
    }

    pub(super) fn finalize_message(&mut self) -> Vec<ResponseEvent> {
        let Some(message) = self.message.as_mut() else {
            return Vec::new();
        };
        if message.completed {
            return Vec::new();
        }
        message.completed = true;
        let item_id = message.item_id.clone();
        let output_index = message.output_index;
        let text = message.text.clone();
        let item = message.to_item();

        vec![
            ResponseEvent::OutputTextDone(OutputTextDoneEvent {
                sequence_number: self.next_sequence_number(),
                item_id,
                output_index,
                content_index: 0,
                text,
                logprobs: Vec::new(),
            }),
            ResponseEvent::OutputItemDone(OutputItemDoneEvent {
                sequence_number: self.next_sequence_number(),
                output_index,
                item,
            }),
        ]
    }

    pub(super) fn finalize_reasoning(&mut self) -> Vec<ResponseEvent> {
        let Some(reasoning) = self.reasoning.as_mut() else {
            return Vec::new();
        };
        if reasoning.completed {
            return Vec::new();
        }
        reasoning.completed = true;
        let item_id = reasoning.item_id.clone();
        let output_index = reasoning.output_index;
        let text = reasoning.text.clone();
        let item = reasoning.to_item();

        vec![
            ResponseEvent::ReasoningSummaryTextDone(ReasoningSummaryTextDoneEvent {
                sequence_number: self.next_sequence_number(),
                item_id,
                output_index,
                summary_index: 0,
                text,
            }),
            ResponseEvent::OutputItemDone(OutputItemDoneEvent {
                sequence_number: self.next_sequence_number(),
                output_index,
                item,
            }),
        ]
    }

    pub(super) fn finalize_tool_call(&mut self, key: &str) -> Vec<ResponseEvent> {
        let Some(tool_call) = self.tool_calls.get_mut(key) else {
            return Vec::new();
        };
        if tool_call.completed {
            return Vec::new();
        }
        tool_call.completed = true;
        let item_id = tool_call.item_id.clone();
        let output_index = tool_call.output_index;
        let arguments = tool_call.arguments.clone();
        let item = tool_call.to_item();

        vec![
            ResponseEvent::FunctionCallArgumentsDone(FunctionCallArgumentsDoneEvent {
                sequence_number: self.next_sequence_number(),
                item_id,
                output_index,
                arguments,
            }),
            ResponseEvent::OutputItemDone(OutputItemDoneEvent {
                sequence_number: self.next_sequence_number(),
                output_index,
                item,
            }),
        ]
    }

    pub(super) fn snapshot(&self) -> ResponseSnapshot {
        let mut ordered = Vec::new();
        if let Some(message) = &self.message {
            ordered.push((message.output_index, message.to_item()));
        }
        for reasoning in self.previous_reasoning.iter().chain(self.reasoning.iter()) {
            ordered.push((reasoning.output_index, reasoning.to_item()));
        }
        for tool_call in self.tool_calls.values() {
            ordered.push((tool_call.output_index, tool_call.to_item()));
        }
        ordered.sort_by_key(|(index, _)| *index);

        ResponseSnapshot {
            id: self.response_id.clone(),
            object: "response".to_string(),
            created_at: self.created_at,
            completed_at: self.completed_at,
            status: self.status,
            incomplete_details: self.incomplete_details.clone(),
            model: self.model.clone(),
            output: ordered.into_iter().map(|(_, item)| item).collect(),
            usage: self.usage.clone(),
            stop_token_id: None,
            stop_token: None,
            generation: None,
        }
    }
}

#[cfg(test)]
mod malformed_function_call_tests {
    use super::*;
    use crate::inference::cloud::chat_completions::stream::{
        StreamParseState as ChatState, parse_sse_event_with_state as parse_chat_sse,
    };
    use crate::inference::cloud::generate_content::sse::parse_sse_event as parse_gemini_sse;
    use crate::inference::cloud::messages::stream::{
        AnthropicStreamState, parse_sse_event as parse_anthropic_sse,
    };

    #[test]
    fn malformed_and_unexpected_tool_calls_finalize_as_incomplete_across_stream_adapters() {
        for finish in ["MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL"] {
            let gemini_raw = serde_json::json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [{"text": "Starting worker now."}]},
                    "finishReason": finish
                }],
                "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 5, "totalTokenCount": 17}
            })
            .to_string();
            let chunks = parse_gemini_sse("message", &gemini_raw);
            let mut adapter = ResponseEventAdapter::new(
                "gemini-4-carbon",
                InferenceStreamMetadataHandle::default(),
            );
            let mut saw_incomplete = false;
            for chunk in chunks {
                for ev in adapter.ingest(chunk.expect("valid chunk")) {
                    if let ResponseEvent::ResponseIncomplete(ref inc) = ev {
                        assert_eq!(inc.response.status, OutputStatus::Incomplete);
                        assert_eq!(
                            inc.response
                                .incomplete_details
                                .as_ref()
                                .map(|d| d.reason.as_str()),
                            Some("malformed_function_call")
                        );
                        saw_incomplete = true;
                    }
                    assert!(
                        !matches!(ev, ResponseEvent::ResponseCompleted(_)),
                        "malformed tool call must never emit ResponseCompleted"
                    );
                }
            }
            assert!(
                saw_incomplete,
                "Gemini {finish} must emit ResponseIncomplete"
            );
        }

        let mut chat_state = ChatState::default();
        let chat_raw = serde_json::json!({
            "choices": [{"delta": {"content": "Trying tool"}, "finish_reason": "malformed_function_call"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
        })
        .to_string();
        let mut chat_adapter =
            ResponseEventAdapter::new("gpt-6.3-astra", InferenceStreamMetadataHandle::default());
        let mut chat_incomplete = false;
        for chunk in parse_chat_sse("message", &chat_raw, &mut chat_state) {
            for ev in chat_adapter.ingest(chunk.expect("valid chat chunk")) {
                if let ResponseEvent::ResponseIncomplete(ref inc) = ev {
                    assert_eq!(
                        inc.response
                            .incomplete_details
                            .as_ref()
                            .map(|d| d.reason.as_str()),
                        Some("malformed_function_call")
                    );
                    chat_incomplete = true;
                }
            }
        }
        assert!(
            chat_incomplete,
            "Chat Completions malformed_function_call must emit ResponseIncomplete"
        );

        let mut anth_state = AnthropicStreamState::default();
        let anth_raw = serde_json::json!({
            "type": "message_delta",
            "delta": {"stop_reason": "unexpected_tool_call"},
            "usage": {"output_tokens": 3}
        })
        .to_string();
        let mut anth_adapter =
            ResponseEventAdapter::new("test-model", InferenceStreamMetadataHandle::default());
        let mut anth_incomplete = false;
        for chunk in parse_anthropic_sse("message_delta", &anth_raw, &mut anth_state) {
            for ev in anth_adapter.ingest(chunk.expect("valid anthropic chunk")) {
                if let ResponseEvent::ResponseIncomplete(ref inc) = ev {
                    assert_eq!(
                        inc.response
                            .incomplete_details
                            .as_ref()
                            .map(|d| d.reason.as_str()),
                        Some("malformed_function_call")
                    );
                    anth_incomplete = true;
                }
            }
        }
        assert!(
            anth_incomplete,
            "Messages stream unexpected_tool_call must emit ResponseIncomplete"
        );
    }
}
