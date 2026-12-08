use std::collections::HashSet;

use crate::inference::responses_wire::{OutputCustomToolCall, ResponseOutputItem};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct WrappedInput {
    input: String,
}

pub(super) struct CustomTools {
    names: HashSet<String>,
    pending: HashSet<String>,
}

impl CustomTools {
    pub(super) fn new(tools: Option<&[Value]>) -> Self {
        let names = tools
            .into_iter()
            .flatten()
            .filter(|tool| tool["type"] == "custom")
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect();
        Self {
            names,
            pending: HashSet::new(),
        }
    }

    pub(super) fn item(&self, item: &mut ResponseOutputItem) -> Result<(), String> {
        let ResponseOutputItem::FunctionCall(call) = item else {
            return Ok(());
        };
        if !self.names.contains(&call.name) {
            return Ok(());
        }
        let input = if call.arguments.is_empty()
            && call.status == crate::inference::OutputStatus::InProgress
        {
            String::new()
        } else {
            Self::unwrap(&call.arguments)?
        };
        *item = ResponseOutputItem::CustomToolCall(OutputCustomToolCall {
            output_type: "custom_tool_call".into(),
            id: call.id.clone(),
            call_id: call.call_id.clone(),
            name: call.name.clone(),
            input,
            status: call.status,
        });
        Ok(())
    }

    fn unwrap(arguments: &str) -> Result<String, String> {
        serde_json::from_str::<WrappedInput>(arguments)
            .map(|args| args.input)
            .map_err(|_| "Custom tool did not return a string input".into())
    }

    pub(super) fn event(
        &mut self,
        event: &mut crate::inference::ResponseEvent,
    ) -> Result<bool, String> {
        use crate::inference::responses_wire::*;
        match event {
            ResponseEvent::OutputItemAdded(e) => {
                if let ResponseOutputItem::FunctionCall(call) = &e.item
                    && self.names.contains(&call.name)
                {
                    self.pending.insert(call.id.clone());
                }
                self.item(&mut e.item)?;
            }
            ResponseEvent::OutputItemDone(e) => {
                if let ResponseOutputItem::FunctionCall(call) = &e.item {
                    self.pending.remove(&call.id);
                }
                self.item(&mut e.item)?;
            }
            ResponseEvent::FunctionCallArgumentsDelta(e) if self.pending.contains(&e.item_id) => {
                return Ok(false);
            }
            ResponseEvent::FunctionCallArgumentsDone(e) if self.pending.contains(&e.item_id) => {
                *event = ResponseEvent::CustomToolCallInputDone(CustomToolCallInputDoneEvent {
                    item_id: e.item_id.clone(),
                    output_index: e.output_index,
                    sequence_number: e.sequence_number,
                    input: Self::unwrap(&e.arguments)?,
                });
            }
            ResponseEvent::ResponseCompleted(e) => {
                for item in &mut e.response.output {
                    self.item(item)?;
                }
            }
            ResponseEvent::ResponseIncomplete(e) => {
                for item in &mut e.response.output {
                    self.item(item)?;
                }
            }
            ResponseEvent::ResponseFailed(e) => {
                for item in &mut e.response.output {
                    self.item(item)?;
                }
            }
            _ => {}
        }
        Ok(true)
    }
}
