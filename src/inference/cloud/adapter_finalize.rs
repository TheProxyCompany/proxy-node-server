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

    pub(super) fn set_usage(&mut self, usage: ProviderUsage) {
        let input_tokens = usage.input_tokens;
        let output_tokens = usage.output_tokens;
        let total_tokens = usage
            .total_tokens
            .unwrap_or_else(|| input_tokens.saturating_add(output_tokens));
        self.usage = Some(ResponseUsage {
            billed_cost_usd: usage.billed_cost_usd,
            request_id: usage.request_id,
            cost_usd: usage.cost_usd,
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
    }

    pub(super) fn on_done(
        &mut self,
        usage: ProviderUsage,
        finish_reason: ProviderFinishReason,
    ) -> Vec<ResponseEvent> {
        self.set_usage(usage);
        let mut events = self.finalize_all_items();
        self.completed_at = Some(Utc::now().timestamp());
        let incomplete_reason = match finish_reason {
            ProviderFinishReason::Length => Some("max_output_tokens"),
            ProviderFinishReason::ContentFilter => Some("content_filter"),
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
            usage: self
                .usage
                .clone()
                .filter(|usage| usage.request_id.is_some() && usage.billed_cost_usd.is_some()),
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
