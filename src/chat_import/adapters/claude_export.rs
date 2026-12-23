//! Anthropic Claude web and desktop export (`conversations.json`, `projects.json`, / `.zip`) adapter.

use std::fs;
use std::path::Path;

use serde_json::Value;

use super::read_zip_entries;
use crate::chat_import::{
    CLAUDE_EXPORT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, ImportedTurn, extract_value_text, file_mtime_secs, normalize_role,
    parse_timestamp_secs, read_sniff_head, stable_hash_hex,
};

pub struct ClaudeExportAdapter;

impl ChatImportAdapter for ClaudeExportAdapter {
    fn descriptor(&self) -> ChatImportAdapterDescriptor {
        ChatImportAdapterDescriptor {
            adapter_id: CLAUDE_EXPORT_ADAPTER_ID.to_string(),
            display_name: "Claude".to_string(),
            subtitle: "Anthropic Claude web or desktop data export".to_string(),
            export_hint:
                "Claude -> Settings -> Privacy -> Export Data (.zip, conversations.json, or projects.json)"
                    .to_string(),
            icon_name: "sparkles".to_string(),
            source_kind: ChatImportSourceKind::ExportFile.into(),
            extensions: vec!["zip".to_string(), "json".to_string()],
            brand_id: "anthropic".to_string(),
            default_agent_id: "claude".to_string(),
        }
    }

    fn sniff(&self, path: &Path, head: &[u8]) -> u8 {
        if path.is_dir() {
            let conv = path.join("conversations.json");
            if conv.is_file() {
                let score = self.sniff(&conv, &read_sniff_head(&conv).unwrap_or_default());
                if score > 0 {
                    return score;
                }
            }
            let projects = path.join("projects.json");
            if projects.is_file() {
                return self.sniff(&projects, &read_sniff_head(&projects).unwrap_or_default());
            }
            return 0;
        }
        if head.starts_with(b"PK\x03\x04") {
            let Ok(bytes) = fs::read(path) else {
                return 0;
            };
            if let Ok(entries) = read_zip_entries(&bytes, is_conv_name)
                && entries
                    .iter()
                    .any(|(_, p)| looks_like_claude_conversations(p))
            {
                return 96;
            }
            if let Ok(entries) = read_zip_entries(&bytes, is_projects_name)
                && entries.iter().any(|(_, p)| looks_like_claude_projects(p))
            {
                return 94;
            }
            return 0;
        }
        if looks_like_claude_conversations(head) {
            return 95;
        }
        if looks_like_claude_projects(head) {
            return 94;
        }
        0
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let fallback_ts = file_mtime_secs(path);
        if path.is_dir() {
            let conv = path.join("conversations.json");
            let projects = path.join("projects.json");
            let mut out = Vec::new();
            let mut found_any = false;
            if conv.is_file() {
                let raw =
                    fs::read(&conv).map_err(|e| format!("reading {}: {e}", conv.display()))?;
                out.extend(parse_anthropic_json(&raw, fallback_ts)?);
                found_any = true;
            }
            if projects.is_file() {
                let raw = fs::read(&projects)
                    .map_err(|e| format!("reading {}: {e}", projects.display()))?;
                out.extend(parse_anthropic_projects_json(&raw, fallback_ts)?);
                found_any = true;
            }
            if !found_any {
                return Err(format!(
                    "reading {}: no conversations.json or projects.json found",
                    path.display()
                ));
            }
            return Ok(out);
        }

        let raw = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if raw.starts_with(b"PK\x03\x04") {
            let mut out = Vec::new();
            for (_, payload) in read_zip_entries(&raw, is_conv_name)? {
                out.extend(parse_anthropic_json(&payload, fallback_ts)?);
            }
            if let Ok(project_entries) = read_zip_entries(&raw, is_projects_name) {
                for (_, payload) in project_entries {
                    out.extend(parse_anthropic_projects_json(&payload, fallback_ts)?);
                }
            }
            return Ok(out);
        }

        let mut out = parse_anthropic_json(&raw, fallback_ts)?;
        if out.is_empty() && looks_like_claude_projects(&raw) {
            out = parse_anthropic_projects_json(&raw, fallback_ts)?;
        }
        Ok(out)
    }
}

fn is_conv_name(name: &str) -> bool {
    name == "conversations.json" || name.ends_with("/conversations.json")
}

fn is_projects_name(name: &str) -> bool {
    name == "projects.json" || name.ends_with("/projects.json")
}

fn looks_like_claude_conversations(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(16_384)]);
    text.contains("\"chat_messages\"") && text.contains("\"sender\"")
}

fn looks_like_claude_projects(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(16_384)]);
    text.contains("\"prompt_template\"")
        || (text.contains("\"docs\"")
            && (text.contains("\"is_private\"")
                || text.contains("\"creator\"")
                || text.contains("\"uuid\"")))
}

fn parse_anthropic_json(
    bytes: &[u8],
    fallback_ts: u64,
) -> Result<Vec<ImportedConversation>, String> {
    let root: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("parsing Claude export JSON: {e}"))?;
    let items: Vec<&Value> = match &root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => map
            .get("conversations")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_else(|| vec![&root]),
        _ => Vec::new(),
    };

    let mut out = Vec::new();
    for conv in items {
        let Some(msgs) = conv.get("chat_messages").and_then(Value::as_array) else {
            continue;
        };
        let created_at = parse_timestamp_secs(conv.get("created_at")).unwrap_or(fallback_ts);
        let updated_at = parse_timestamp_secs(conv.get("updated_at")).unwrap_or(created_at);
        let turns: Vec<ImportedTurn> = msgs
            .iter()
            .filter_map(|m| {
                let role = normalize_role(
                    m.get("sender")
                        .or_else(|| m.get("role"))
                        .and_then(Value::as_str)
                        .unwrap_or("human"),
                );
                if role == "system" {
                    return None;
                }
                let content = extract_claude_msg_text(m);
                let ts = parse_timestamp_secs(m.get("created_at").or_else(|| m.get("updated_at")))
                    .unwrap_or(created_at);
                (!content.trim().is_empty()).then_some(ImportedTurn {
                    role,
                    content,
                    timestamp: ts,
                })
            })
            .collect();
        if turns.is_empty() {
            continue;
        }
        let raw_id = conv
            .get("uuid")
            .or_else(|| conv.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let source_id = match raw_id {
            Some(id) => format!("claude_export:{id}"),
            None => format!(
                "claude_export:{}",
                stable_hash_hex(&format!("{created_at}:{}", turns[0].content))
            ),
        };
        let raw_name = conv
            .get("name")
            .or_else(|| conv.get("title"))
            .and_then(Value::as_str);
        out.push(ImportedConversation::from_turns(
            source_id,
            CLAUDE_EXPORT_ADAPTER_ID,
            raw_name,
            "Claude Conversation",
            "owner".to_string(),
            created_at,
            updated_at,
            vec!["user".to_string(), "Claude".to_string()],
            turns,
        ));
    }
    Ok(out)
}

fn parse_anthropic_projects_json(
    bytes: &[u8],
    fallback_ts: u64,
) -> Result<Vec<ImportedConversation>, String> {
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("parsing Claude projects export JSON: {e}"))?;
    let items: Vec<&Value> = match &root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => map
            .get("projects")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_else(|| vec![&root]),
        _ => Vec::new(),
    };

    let mut out = Vec::new();
    for project in items {
        let Some(obj) = project.as_object() else {
            continue;
        };
        let raw_name = obj
            .get("name")
            .or_else(|| obj.get("title"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let prompt_template = obj
            .get("prompt_template")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let created_at = parse_timestamp_secs(obj.get("created_at")).unwrap_or(fallback_ts);
        let updated_at = parse_timestamp_secs(obj.get("updated_at")).unwrap_or(created_at);

        let mut turns = Vec::new();
        let mut overview_sections = Vec::new();
        if let Some(name) = raw_name {
            overview_sections.push(format!("Claude Project: {name}"));
        }
        if let Some(desc) = description {
            overview_sections.push(format!("Description:\n{desc}"));
        }
        if let Some(prompt) = prompt_template {
            overview_sections.push(format!("Custom Instructions:\n{prompt}"));
        }
        if description.is_some() || prompt_template.is_some() {
            turns.push(ImportedTurn {
                role: "user".to_string(),
                content: overview_sections.join("\n\n"),
                timestamp: created_at,
            });
        }

        let doc_entries = obj
            .get("docs")
            .or_else(|| obj.get("files"))
            .and_then(Value::as_array);
        if let Some(docs) = doc_entries {
            for doc in docs {
                let doc_name = doc
                    .get("filename")
                    .or_else(|| doc.get("title"))
                    .or_else(|| doc.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let doc_body = doc
                    .get("content")
                    .or_else(|| doc.get("text"))
                    .map(extract_value_text)
                    .unwrap_or_default();
                let doc_body = doc_body.trim();
                if doc_body.is_empty() {
                    continue;
                }
                let content = match doc_name {
                    Some(name) => format!("Project Document: {name}\n\n{doc_body}"),
                    None => doc_body.to_string(),
                };
                let doc_ts =
                    parse_timestamp_secs(doc.get("updated_at").or_else(|| doc.get("created_at")))
                        .unwrap_or(updated_at);
                turns.push(ImportedTurn {
                    role: "user".to_string(),
                    content,
                    timestamp: doc_ts,
                });
            }
        }

        if turns.is_empty() {
            continue;
        }

        let raw_id = obj
            .get("uuid")
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let source_id = match raw_id {
            Some(id) => format!("claude_export:project:{id}"),
            None => format!(
                "claude_export:project:{}",
                stable_hash_hex(&format!(
                    "{created_at}:{}:{}",
                    raw_name.unwrap_or_default(),
                    turns[0].content
                ))
            ),
        };
        let title = raw_name.map(|n| format!("Project: {n}"));
        out.push(ImportedConversation::from_turns(
            source_id,
            CLAUDE_EXPORT_ADAPTER_ID,
            title.as_deref(),
            "Claude Project",
            "owner".to_string(),
            created_at,
            updated_at,
            vec!["user".to_string(), "Claude".to_string()],
            turns,
        ));
    }
    Ok(out)
}

pub(crate) fn extract_claude_msg_text(msg: &Value) -> String {
    if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
        let joined: Vec<String> = blocks
            .iter()
            .filter(|b| {
                b.get("type")
                    .and_then(Value::as_str)
                    .is_none_or(|t| t == "text" || t == "tool_result")
            })
            .map(extract_value_text)
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            return joined.join("\n");
        }
    }
    if let Some(s) = msg
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return s.to_string();
    }
    msg.get("content")
        .map(extract_value_text)
        .unwrap_or_default()
}
