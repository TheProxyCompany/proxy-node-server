use std::collections::HashMap;

use serde_json::{Value, json};

use crate::inference::responses_wire::{ResponsesToolKind, ResponsesToolRegistry, WireMediaSlot};
use crate::inference::{ContentBlock, Message, OMITTED_VIDEO_NOTICE};

pub(super) fn parse_chat_messages_input(
    raw_msgs: &[Value],
    registry: &mut ResponsesToolRegistry,
    wire: &mut Vec<Value>,
    media_slots: &mut HashMap<(usize, usize), WireMediaSlot>,
) -> Result<Vec<Message>, String> {
    let mut messages = Vec::with_capacity(raw_msgs.len());
    for raw in raw_msgs {
        let wire_role = raw
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .trim()
            .to_ascii_lowercase();
        let chat: crate::inference::http::chat::request::ChatMessage =
            serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
        let mut msg = chat.to_inference_message()?;
        msg.normalize_blocks();
        append_chat_converted_message(&wire_role, msg, registry, wire, media_slots, &mut messages)?;
    }
    Ok(messages)
}

pub(super) trait NormalizeMessageBlocks {
    fn normalize_blocks(&mut self);
}

impl NormalizeMessageBlocks for Message {
    fn normalize_blocks(&mut self) {
        for block in &mut self.content {
            if let ContentBlock::Image { source } = block {
                let taken = std::mem::replace(
                    source,
                    crate::inference::ImageSource::Url {
                        url: String::new(),
                        media_type: None,
                    },
                );
                *source = taken.into_normalized();
            }
        }
    }
}

pub(super) fn append_chat_converted_message(
    wire_role: &str,
    mut message: Message,
    registry: &mut ResponsesToolRegistry,
    wire: &mut Vec<Value>,
    media_slots: &mut HashMap<(usize, usize), WireMediaSlot>,
    messages: &mut Vec<Message>,
) -> Result<(), String> {
    for block in &mut message.content {
        if let ContentBlock::Image {
            source: crate::inference::ImageSource::Url { url, .. },
        } = block
        {
            if url.trim().starts_with("proxy://") {
                return Err(format!(
                    "Unresolved internal content reference `{}`: backing file is missing or unreadable in the active Proxy content directory",
                    url.trim()
                ));
            }
        }
    }
    let text_type: &'static str = if wire_role == "assistant" {
        "output_text"
    } else {
        "input_text"
    };
    let mut msg_parts: Vec<Value> = Vec::new();
    let mut pending_slots: Vec<(usize, usize)> = Vec::new();

    for (local_blk_idx, block) in message.content.iter_mut().enumerate() {
        match block {
            ContentBlock::ResponsesItem { item } => wire.push(item.clone()),
            ContentBlock::ProviderReasoning { .. } => {}
            ContentBlock::Text { text, .. } => {
                msg_parts.push(json!({ "type": text_type, "text": text }));
            }
            ContentBlock::Image { source } => {
                let part_idx = msg_parts.len();
                if source.is_video() {
                    msg_parts.push(json!({ "type": text_type, "text": OMITTED_VIDEO_NOTICE }));
                } else {
                    msg_parts.push(json!({
                        "type": "input_image",
                        "image_url": source.to_url_string(),
                    }));
                    pending_slots.push((local_blk_idx, part_idx));
                }
            }
            ContentBlock::ToolUse {
                id,
                name,
                input: args,
                ..
            } => {
                let orig_name = name.clone();
                let mapped =
                    registry.resolve_history_call(ResponsesToolKind::Function, None, &orig_name);
                *name = mapped;
                wire.push(json!({
                    "type": "function_call",
                    "call_id": id,
                    "name": orig_name,
                    "arguments": serde_json::to_string(args).unwrap_or_default(),
                }));
            }
            ContentBlock::ToolResult {
                tool_use_id,
                content,
                ..
            } => {
                wire.push(json!({
                    "type": "function_call_output",
                    "call_id": tool_use_id,
                    "output": content,
                }));
            }
        }
    }

    let mut message_wire_idx = None;
    if !msg_parts.is_empty() {
        let out_role = if wire_role == "tool" {
            "user"
        } else {
            wire_role
        };
        let idx = wire.len();
        wire.push(json!({
            "type": "message",
            "role": out_role,
            "content": msg_parts,
        }));
        message_wire_idx = Some(idx);
    }

    let (final_msg_idx, blk_offset) = append_assistant_history(messages, message);
    if let Some(item_idx) = message_wire_idx {
        for (local_blk_idx, part_idx) in pending_slots {
            media_slots.insert(
                (final_msg_idx, blk_offset + local_blk_idx),
                WireMediaSlot {
                    item_index: item_idx,
                    field: "content",
                    part_index: part_idx,
                    text_type,
                },
            );
        }
    }
    Ok(())
}

use super::input::append_assistant_history;
