//! OpenAI ChatGPT `conversations.json` (mapping graph or messages array) and `.zip` archive adapter.

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;

use super::SourceTurns;
use super::zip::{ZipProbe, read_bounded_file, read_zip_entries_from_path, zip_contains};
use crate::chat_import::util::parse_timestamp;
use crate::chat_import::{
    CHATGPT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, extract_value_text, normalize_role, read_sniff_head, stable_hash_hex,
    util::file_mtime,
};

pub struct ChatGptAdapter;

impl ChatImportAdapter for ChatGptAdapter {
    fn descriptor(&self) -> ChatImportAdapterDescriptor {
        ChatImportAdapterDescriptor {
            adapter_id: CHATGPT_ADAPTER_ID.to_string(),
            display_name: "ChatGPT".to_string(),
            subtitle: "OpenAI ChatGPT data export archive or conversations.json".to_string(),
            export_hint:
                "ChatGPT -> Settings -> Data Controls -> Export Data (.zip or conversations.json)"
                    .to_string(),
            icon_name: "bubble.left.and.bubble.right".to_string(),
            source_kind: ChatImportSourceKind::ExportFile.into(),
            extensions: vec!["zip".to_string(), "json".to_string()],
            brand_id: "openai".to_string(),
            default_agent_id: "gpt".to_string(),
        }
    }

    fn sniff(&self, path: &Path, head: &[u8]) -> u8 {
        if path.is_dir() {
            let conv = path.join("conversations.json");
            return if conv.is_file() {
                self.sniff(&conv, &read_sniff_head(&conv).unwrap_or_default())
            } else {
                0
            };
        }
        if head.starts_with(b"PK\x03\x04") {
            let matched = zip_contains(path, is_conv_json_name, ZipProbe::Head, |_, head| {
                let text = String::from_utf8_lossy(head);
                text.contains("\"mapping\"") || text.contains("\"current_node\"")
            });
            return if matched { 96 } else { 0 };
        }
        let text = String::from_utf8_lossy(head);
        if text.contains("\"mapping\"")
            && (text.contains("\"current_node\"") || text.contains("\"author\""))
        {
            return 95;
        }
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if fname.eq_ignore_ascii_case("conversations.json")
            && text.contains("\"conversation_id\"")
            && text.contains("\"create_time\"")
        {
            return 85;
        }
        0
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let target = if path.is_dir() {
            path.join("conversations.json")
        } else {
            path.to_path_buf()
        };
        let fallback_ts = file_mtime(&target);
        if read_sniff_head(&target)?.starts_with(b"PK\x03\x04") {
            let mut out = Vec::new();
            read_zip_entries_from_path(&target, is_conv_json_name, |_, payload| {
                out.extend(parse_conversations_bytes(payload, fallback_ts)?);
                Ok(())
            })?;
            return Ok(out);
        }
        parse_conversations_bytes(&read_bounded_file(&target)?, fallback_ts)
            .map_err(|err| format!("{}: {err}", target.display()))
    }
}

fn is_conv_json_name(name: &str) -> bool {
    name == "conversations.json"
        || name.ends_with("/conversations.json")
        || (name.contains("conversations-") && name.ends_with(".json"))
}

fn parse_conversations_bytes(
    bytes: &[u8],
    fallback_ts: std::time::Duration,
) -> Result<Vec<ImportedConversation>, String> {
    let root = super::json::parse(bytes).map_err(|e| format!("parsing ChatGPT JSON: {e}"))?;
    let items: Vec<&Value> = match &root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => map
            .get("conversations")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_else(|| vec![&root]),
        _ => Vec::new(),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| parse_single_conversation(item, fallback_ts))
        .collect())
}

fn parse_single_conversation(
    conv: &Value,
    fallback_ts: std::time::Duration,
) -> Option<ImportedConversation> {
    let created = parse_timestamp(conv.get("create_time"));
    let updated = parse_timestamp(conv.get("update_time"));
    let mut source = SourceTurns::default();
    if let Some(mapping) = conv.get("mapping").and_then(Value::as_object) {
        extract_mapping_turns(
            mapping,
            conv.get("current_node").and_then(Value::as_str),
            created.or(updated),
            &mut source,
        );
    } else if let Some(msgs) = conv.get("messages").and_then(Value::as_array) {
        for message in msgs {
            extract_msg_turn(message, &mut source);
        }
    }
    let (dates, turns) = source.resolve(created, updated, fallback_ts);
    if turns.is_empty() {
        return None;
    }
    let raw_id = conv
        .get("conversation_id")
        .or_else(|| conv.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let source_id = match raw_id {
        Some(id) => format!("chatgpt:{id}"),
        None => format!(
            "chatgpt:{}",
            stable_hash_hex(&format!(
                "{}:{}:{}",
                conv.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                dates.0,
                turns[0].content
            ))
        ),
    };
    let mut item = ImportedConversation::from_dated_turns(
        source_id,
        CHATGPT_ADAPTER_ID,
        conv.get("title").and_then(Value::as_str),
        "ChatGPT Conversation",
        "owner".to_string(),
        dates,
        vec!["user".to_string(), "ChatGPT".to_string()],
        turns,
    );
    item.synthetic_source_id = raw_id.is_none();
    Some(item)
}

fn extract_mapping_turns(
    mapping: &serde_json::Map<String, Value>,
    current_node: Option<&str>,
    default_ts: Option<std::time::Duration>,
    source: &mut SourceTurns,
) {
    let ordered_ids = if let Some(leaf) = current_node.filter(|id| mapping.contains_key(*id)) {
        let (mut chain, mut seen, mut cur) = (Vec::new(), HashSet::new(), Some(leaf));
        while let Some(id) = cur {
            if !seen.insert(id) {
                break;
            }
            chain.push(id.to_string());
            cur = mapping
                .get(id)
                .and_then(|n| n.get("parent"))
                .and_then(Value::as_str);
        }
        chain.reverse();
        chain
    } else {
        let mut ids: Vec<String> = mapping.keys().cloned().collect();
        ids.sort_by_key(|k| {
            mapping
                .get(k)
                .and_then(|n| n.get("message"))
                .and_then(|m| parse_timestamp(m.get("create_time")))
                .or(default_ts)
        });
        ids
    };
    for message in ordered_ids
        .into_iter()
        .filter_map(|id| mapping.get(&id).and_then(|n| n.get("message")))
        .filter(|m| !m.is_null())
    {
        extract_msg_turn(message, source);
    }
}

fn extract_msg_turn(msg: &Value, source: &mut SourceTurns) {
    if msg
        .pointer("/metadata/is_visually_hidden_from_conversation")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return;
    }
    let role_raw = msg
        .pointer("/author/role")
        .or_else(|| msg.get("role"))
        .and_then(Value::as_str)
        .unwrap_or("user");
    let role = normalize_role(role_raw);
    if role == "system" {
        return;
    }
    let content = msg
        .get("content")
        .map(extract_value_text)
        .unwrap_or_default();
    if content.trim().is_empty() {
        return;
    }
    source.push(
        role,
        content,
        parse_timestamp(msg.get("create_time")).or_else(|| parse_timestamp(msg.get("timestamp"))),
        parse_timestamp(msg.get("update_time")),
    );
}
