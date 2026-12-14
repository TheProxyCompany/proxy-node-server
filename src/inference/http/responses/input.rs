use std::collections::HashMap;

use serde_json::{Value, json};

use super::parse::{parse_message_content, parse_role, parse_tool_input_object, parse_tool_output};
use crate::inference::responses_wire::{ResponsesToolKind, ResponsesToolRegistry, WireMediaSlot};
use crate::inference::{ContentBlock, Message, Role};

use super::chat_input::{NormalizeMessageBlocks, append_chat_converted_message};
pub(super) fn responses_input_to_messages(
    input: &Value,
    registry: &mut ResponsesToolRegistry,
    wire: &mut Vec<Value>,
    media_slots: &mut HashMap<(usize, usize), WireMediaSlot>,
    unrepresentable_input: &mut Option<String>,
) -> Result<Vec<Message>, String> {
    if let Some(text) = input.as_str() {
        wire.push(json!({
            "type": "message",
            "role": "user",
            "content": text,
        }));
        return Ok(vec![Message::user(text)]);
    }
    let items = input
        .as_array()
        .ok_or("Expected a string or array for Responses input")?;
    let mut messages = Vec::with_capacity(items.len());

    for item in items {
        let string = |key: &str| {
            item[key]
                .as_str()
                .ok_or_else(|| format!("Expected string '{key}' in Responses input"))
        };
        let kind = match item.get("type") {
            Some(_) => string("type")?,
            None => "message",
        };
        match kind {
            "message" => {
                let raw_role = string("role")?.trim().to_ascii_lowercase();
                let speaker_name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if raw_role == "tool" {
                    let call_id = string("tool_call_id")?;
                    let parsed = parse_tool_output(
                        call_id,
                        item.get("content").unwrap_or(&Value::Null),
                        item["is_error"].as_bool(),
                    )?;
                    if parsed.has_native_file && unrepresentable_input.is_none() {
                        *unrepresentable_input = Some(
                            "Responses file attachment cannot be represented on translated route"
                                .into(),
                        );
                    }
                    let item_index = wire.len();
                    wire.push(json!({
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": parsed.native_value,
                    }));
                    let (msg_idx, blk_offset) = append_assistant_history(
                        &mut messages,
                        Message {
                            role: Role::User,
                            name: speaker_name,
                            reasoning_content: None,
                            content: parsed.blocks,
                        },
                    );
                    for (local_blk, part_idx) in parsed.media_offsets {
                        media_slots.insert(
                            (msg_idx, blk_offset + local_blk),
                            WireMediaSlot {
                                item_index,
                                field: "output",
                                part_index: part_idx,
                                text_type: "input_text",
                            },
                        );
                    }
                    continue;
                }

                let canonical_role = parse_role(&raw_role)?;
                let has_chat_only_structure = (canonical_role == Role::Assistant
                    && crate::inference::cloud::chat_completions::signature(item).is_some())
                    || item.get("tool_calls").is_some()
                    || [
                        "reasoning_details",
                        "extra_content",
                        "reasoning_content",
                        "generation",
                    ]
                    .iter()
                    .any(|key| item.get(key).is_some());
                let chat_parts = item["content"].as_array().is_none_or(|parts| {
                    !parts.iter().any(|p| {
                        matches!(
                            p["type"].as_str(),
                            Some("input_text" | "output_text" | "input_image" | "input_video")
                        )
                    })
                });
                if chat_parts && has_chat_only_structure {
                    let chat: crate::inference::http::chat::request::ChatMessage =
                        serde_json::from_value(item.clone()).map_err(|e| e.to_string())?;
                    let mut msg = chat.to_inference_message()?;
                    msg.normalize_blocks();
                    append_chat_converted_message(
                        &raw_role,
                        msg,
                        registry,
                        wire,
                        media_slots,
                        &mut messages,
                    )?;
                    continue;
                }

                let text_type = if canonical_role == Role::Assistant {
                    "output_text"
                } else {
                    "input_text"
                };
                let content_val = item.get("content").ok_or("Expected message content")?;
                let mut parsed = parse_message_content(content_val, text_type)?;
                if parsed.has_native_file && unrepresentable_input.is_none() {
                    *unrepresentable_input = Some(
                        "Responses file attachment cannot be represented on translated route"
                            .into(),
                    );
                }
                if let Some(top_cache) = item.get("cache_control").filter(|v| !v.is_null()) {
                    let any_marked = parsed.blocks.iter().any(|b| {
                        matches!(
                            b,
                            ContentBlock::Text {
                                cache_control: Some(_),
                                ..
                            }
                        )
                    });
                    if !any_marked
                        && let Some(ContentBlock::Text { cache_control, .. }) = parsed
                            .blocks
                            .iter_mut()
                            .rev()
                            .find(|b| matches!(b, ContentBlock::Text { .. }))
                    {
                        *cache_control = Some(top_cache.clone());
                    }
                }

                let mut has_google_alias = false;
                if let Some(extra) = item.get("extra_content").filter(|v| !v.is_null()) {
                    parsed.blocks.extend(
                        crate::inference::http::chat::request::normalize::parse_extra_content(
                            canonical_role,
                            extra,
                        )?,
                    );
                } else if canonical_role == Role::Assistant
                    && let Some(block) =
                        crate::inference::cloud::chat_completions::google_tool_metadata(item)
                {
                    has_google_alias = true;
                    parsed.blocks.push(ContentBlock::ProviderReasoning {
                        provider: "google".into(),
                        block,
                    });
                }

                let mut native = item.clone();
                if let Some(obj) = native.as_object_mut() {
                    for key in [
                        "cache_control",
                        "name",
                        "extra_content",
                        "thoughtSignature",
                        "thought_signature",
                        "provider_metadata",
                        "google",
                    ] {
                        obj.remove(key);
                    }
                    if has_google_alias {
                        obj.remove("metadata");
                    }
                    obj.insert("type".to_string(), json!("message"));
                    obj.insert("role".to_string(), json!(raw_role));
                    obj.insert("content".to_string(), parsed.native_value);
                }
                let item_index = wire.len();
                wire.push(native);

                if !parsed.blocks.is_empty() || !parsed.has_native_file {
                    let (msg_idx, blk_offset) = append_assistant_history(
                        &mut messages,
                        Message {
                            role: canonical_role,
                            name: speaker_name,
                            reasoning_content: None,
                            content: parsed.blocks,
                        },
                    );
                    for (local_blk, part_idx) in parsed.media_offsets {
                        media_slots.insert(
                            (msg_idx, blk_offset + local_blk),
                            WireMediaSlot {
                                item_index,
                                field: "content",
                                part_index: part_idx,
                                text_type,
                            },
                        );
                    }
                }
            }
            "function_call" | "custom_tool_call" => {
                let call_id = string("call_id")?.to_string();
                let orig_name = string("name")?.trim();
                if orig_name.is_empty() {
                    return Err("Tool call input requires a non-empty name".into());
                }
                let namespace = item
                    .get("namespace")
                    .filter(|v| !v.is_null())
                    .map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or("Invalid tool call namespace")
                    })
                    .transpose()?;
                let tool_kind = if kind == "custom_tool_call" {
                    ResponsesToolKind::Custom
                } else {
                    ResponsesToolKind::Function
                };
                let provider_name = registry.resolve_history_call(tool_kind, namespace, orig_name);
                let parsed_input = if kind == "custom_tool_call" {
                    json!({ "input": string("input")? })
                } else {
                    parse_tool_input_object(string("arguments")?)
                };
                wire.push(item.clone());
                append_assistant_history(
                    &mut messages,
                    Message {
                        role: Role::Assistant,
                        name: None,
                        reasoning_content: None,
                        content: vec![ContentBlock::ToolUse {
                            id: call_id,
                            name: provider_name,
                            input: parsed_input,
                            provider_metadata:
                                crate::inference::cloud::chat_completions::google_tool_metadata(
                                    item,
                                ),
                        }],
                    },
                );
            }
            "function_call_output" | "custom_tool_call_output" => {
                let call_id = string("call_id")?;
                let raw_out = item.get("output").ok_or("Expected tool output")?;
                let parsed = parse_tool_output(call_id, raw_out, item["is_error"].as_bool())?;
                if parsed.has_native_file && unrepresentable_input.is_none() {
                    *unrepresentable_input = Some(
                        "Responses file attachment cannot be represented on translated route"
                            .into(),
                    );
                }
                let mut native = item.clone();
                if let Some(obj) = native.as_object_mut() {
                    obj.remove("is_error");
                    obj.remove("cache_control");
                    obj.insert("output".to_string(), parsed.native_value);
                }
                let item_index = wire.len();
                wire.push(native);
                let (msg_idx, blk_offset) = append_assistant_history(
                    &mut messages,
                    Message {
                        role: Role::User,
                        name: None,
                        reasoning_content: None,
                        content: parsed.blocks,
                    },
                );
                for (local_blk, part_idx) in parsed.media_offsets {
                    media_slots.insert(
                        (msg_idx, blk_offset + local_blk),
                        WireMediaSlot {
                            item_index,
                            field: "output",
                            part_index: part_idx,
                            text_type: "input_text",
                        },
                    );
                }
            }
            "reasoning" => {
                let blocks =
                    crate::inference::provider_reasoning_blocks(item.get("provider_metadata"))
                        .map_err(|e| e.to_string())?;
                let text = ["summary", "content"]
                    .iter()
                    .filter_map(|k| item[k].as_array())
                    .flatten()
                    .filter_map(|p| p["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut native = item.clone();
                let mut include_native = true;
                if native
                    .as_object_mut()
                    .and_then(|o| o.remove("provider_metadata"))
                    .is_some()
                    && text.is_empty()
                    && native.get("encrypted_content").is_none()
                {
                    include_native = false;
                }
                if include_native {
                    wire.push(native);
                }
                if !blocks.is_empty() || !text.is_empty() {
                    append_assistant_history(
                        &mut messages,
                        Message {
                            role: Role::Assistant,
                            name: None,
                            reasoning_content: (!text.is_empty()).then_some(text),
                            content: blocks,
                        },
                    );
                }
            }
            "generation" => continue,
            "item_reference" => {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Responses item_reference requires a non-empty id")?;
                let _ = id;
                if unrepresentable_input.is_none() {
                    *unrepresentable_input = Some(
                        "Responses item_reference cannot be represented on translated route".into(),
                    );
                }
                wire.push(item.clone());
            }
            "compaction" => {
                if unrepresentable_input.is_none() {
                    *unrepresentable_input = Some(
                        "Responses compaction item cannot be represented on translated route"
                            .into(),
                    );
                }
                wire.push(item.clone());
            }
            hosted if crate::inference::responses_wire::is_hosted_response_item(hosted) => {
                unrepresentable_input.get_or_insert_with(|| {
                    format!("Responses input item '{hosted}' requires a native Responses route")
                });
                wire.push(item.clone());
            }
            _ => return Err(format!("Unsupported Responses input type '{kind}'")),
        }
    }
    Ok(messages)
}

pub(super) fn append_assistant_history(
    messages: &mut Vec<Message>,
    message: Message,
) -> (usize, usize) {
    let has_text = |msg: &Message| {
        msg.content
            .iter()
            .any(|block| matches!(block, ContentBlock::Text { .. }))
    };
    if message.role == Role::Assistant
        && let Some((idx, previous)) =
            messages
                .iter_mut()
                .enumerate()
                .next_back()
                .filter(|(_, previous)| {
                    previous.role == Role::Assistant
                        && !(has_text(&message) && has_text(previous))
                        && previous
                            .name
                            .as_ref()
                            .zip(message.name.as_ref())
                            .is_none_or(|(a, b)| a == b)
                        && !(previous.reasoning_content.is_some()
                            && message.reasoning_content.is_some())
                        && (message.content.iter().any(|block| matches!(block, ContentBlock::ProviderReasoning { provider, .. } if provider == "google"))
                            || previous.reasoning_content.is_some()
                            || previous.content.iter().any(|block| {
                                matches!(block, ContentBlock::ProviderReasoning { .. })
                            }))
                })
    {
        let offset = previous.content.len();
        if previous.name.is_none() {
            previous.name = message.name;
        }
        if previous.reasoning_content.is_none() {
            previous.reasoning_content = message.reasoning_content;
        }
        previous.content.extend(message.content);
        return (idx, offset);
    }
    let idx = messages.len();
    messages.push(message);
    (idx, 0)
}
