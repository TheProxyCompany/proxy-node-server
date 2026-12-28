//! Anthropic Claude web and desktop export (`conversations.json`, `projects.json`, / `.zip`) adapter.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::read_zip_entries;
use crate::chat_import::{
    CLAUDE_EXPORT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, ImportedTurn, extract_value_text, file_mtime_secs, normalize_role,
    parse_timestamp_secs, read_sniff_head,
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
            return export_files(path)
                .unwrap_or_default()
                .iter()
                .filter_map(|file| {
                    read_sniff_head(file)
                        .ok()
                        .map(|head| Self::sniff_json(&file.to_string_lossy(), &head))
                })
                .max()
                .unwrap_or(0);
        }
        if head.starts_with(b"PK\x03\x04") {
            let Ok(bytes) = fs::read(path) else {
                return 0;
            };
            let Ok(entries) = read_zip_entries(&bytes, is_export_name) else {
                return 0;
            };
            return entries
                .iter()
                .map(|(name, bytes)| Self::sniff_json(name, bytes))
                .max()
                .unwrap_or(0);
        }
        Self::sniff_json(&path.to_string_lossy(), head)
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let fallback_ts = file_mtime_secs(path);
        let mut out = Vec::new();
        if path.is_dir() {
            let files =
                export_files(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            if files.is_empty() {
                return Err(format!(
                    "reading {}: no conversations or projects found",
                    path.display()
                ));
            }
            for file in files {
                let raw =
                    fs::read(&file).map_err(|e| format!("reading {}: {e}", file.display()))?;
                out.extend(parse_part(&file.to_string_lossy(), &raw, fallback_ts)?);
            }
        } else {
            let raw = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            if raw.starts_with(b"PK\x03\x04") {
                for (name, payload) in read_zip_entries(&raw, is_export_name)? {
                    out.extend(parse_part(&name, &payload, fallback_ts)?);
                }
            } else {
                out = parse_part(&path.to_string_lossy(), &raw, fallback_ts)?;
            }
        }
        Ok(disambiguate_source_ids(out))
    }
}

impl ClaudeExportAdapter {
    fn sniff_json(name: &str, head: &[u8]) -> u8 {
        if looks_like_claude_conversations(head) {
            95
        } else if looks_like_claude_projects(head)
            || (is_projects_name(name) && {
                let text = String::from_utf8_lossy(head);
                text.contains("\"name\"") || text.contains("\"title\"")
            })
        {
            94
        } else {
            0
        }
    }
}

fn export_files(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if is_export_name(&entry.file_name().to_string_lossy()) && entry.file_type()?.is_file() {
            files.push(entry.path());
        }
    }
    files.sort_unstable();
    Ok(files)
}

fn parse_part(
    name: &str,
    raw: &[u8],
    timestamp: u64,
) -> Result<Vec<(ImportedConversation, String)>, String> {
    if is_projects_name(name) {
        return parse_anthropic_projects_json(raw, timestamp);
    }
    let chats = parse_anthropic_json(raw, timestamp)?;
    if chats.is_empty() && looks_like_claude_projects(raw) {
        return parse_anthropic_projects_json(raw, timestamp);
    }
    Ok(chats)
}

fn is_export_name(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or_default();
    (file.starts_with("conversations") && file.ends_with(".json")) || is_projects_name(file)
}

fn is_projects_name(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or_default();
    file.starts_with("projects") && file.ends_with(".json")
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

fn first_non_empty_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        obj.get(*key)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

fn export_items<'a>(root: &'a Value, key: &str) -> &'a [Value] {
    match root {
        Value::Array(items) => items,
        Value::Object(map) => map
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(root)),
        _ => &[],
    }
}

fn source_id(
    prefix: &str,
    obj: &Value,
    created: Option<u64>,
    updated: Option<u64>,
    raw_name: Option<&str>,
    turns: &[ImportedTurn],
) -> (String, String) {
    // File modification time belongs to the export, not the record.
    let mut hash = Sha256::new();
    hash.update(created.unwrap_or_default().to_be_bytes());
    hash.update(updated.or(created).unwrap_or_default().to_be_bytes());
    for field in std::iter::once(raw_name.unwrap_or_default()).chain(
        turns
            .iter()
            .flat_map(|turn| [turn.role.as_str(), turn.content.as_str()]),
    ) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    let digest = format!("{:x}", hash.finalize());
    let id = first_non_empty_str(obj, &["uuid", "id"]).unwrap_or(&digest[..24]);
    (format!("{prefix}:{id}"), digest)
}

fn disambiguate_source_ids(
    records: Vec<(ImportedConversation, String)>,
) -> Vec<ImportedConversation> {
    let mut used = HashSet::new();
    let mut duplicates = HashSet::new();
    for (record, _) in &records {
        if !used.insert(record.source_id.clone()) {
            duplicates.insert(record.source_id.clone());
        }
    }
    let mut occurrences = HashMap::<String, usize>::new();
    records
        .into_iter()
        .map(|(mut record, digest)| {
            if duplicates.contains(&record.source_id) {
                let base = format!("{}:{}", record.source_id, &digest[..12]);
                let count = occurrences.entry(base.clone()).or_default();
                record.source_id = base.clone();
                while !used.insert(record.source_id.clone()) {
                    *count += 1;
                    record.source_id = format!("{base}:{}", *count + 1);
                }
            }
            record
        })
        .collect()
}

fn parse_anthropic_json(
    bytes: &[u8],
    fallback_ts: u64,
) -> Result<Vec<(ImportedConversation, String)>, String> {
    let root: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("parsing Claude export JSON: {e}"))?;
    let mut out = Vec::new();
    for conv in export_items(&root, "conversations") {
        let Some(msgs) = conv.get("chat_messages").and_then(Value::as_array) else {
            continue;
        };
        let created = parse_timestamp_secs(conv.get("created_at"));
        let updated = parse_timestamp_secs(conv.get("updated_at"));
        let created_at = created.unwrap_or(fallback_ts);
        let updated_at = updated.unwrap_or(created_at);
        let turns: Vec<ImportedTurn> = msgs
            .iter()
            .filter_map(|m| {
                let role =
                    normalize_role(first_non_empty_str(m, &["sender", "role"]).unwrap_or("human"));
                if role == "system" {
                    return None;
                }
                let content = extract_claude_msg_text(m);
                let ts = parse_timestamp_secs(m.get("created_at"))
                    .or_else(|| parse_timestamp_secs(m.get("updated_at")))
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
        let raw_name = first_non_empty_str(conv, &["name", "title"]);
        let (source_id, digest) =
            source_id("claude_export", conv, created, updated, raw_name, &turns);
        out.push((
            ImportedConversation::from_turns(
                source_id,
                CLAUDE_EXPORT_ADAPTER_ID,
                raw_name,
                "Claude Conversation",
                "owner".to_string(),
                created_at,
                updated_at,
                vec!["user".to_string(), "Claude".to_string()],
                turns,
            ),
            digest,
        ));
    }
    Ok(out)
}

fn parse_anthropic_projects_json(
    bytes: &[u8],
    fallback_ts: u64,
) -> Result<Vec<(ImportedConversation, String)>, String> {
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("parsing Claude projects export JSON: {e}"))?;
    let mut out = Vec::new();
    for obj in export_items(&root, "projects") {
        let raw_name = first_non_empty_str(obj, &["name", "title"]);
        let description = first_non_empty_str(obj, &["description"]);
        let prompt_template = first_non_empty_str(obj, &["prompt_template"]);
        let created = parse_timestamp_secs(obj.get("created_at"));
        let updated = parse_timestamp_secs(obj.get("updated_at"));
        let created_at = created.unwrap_or(fallback_ts);
        let updated_at = updated.unwrap_or(created_at);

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
        if !overview_sections.is_empty() {
            turns.push(ImportedTurn {
                role: "user".to_string(),
                content: overview_sections.join("\n\n"),
                timestamp: created_at,
            });
        }

        let mut seen = HashSet::new();
        for doc in ["docs", "files"]
            .into_iter()
            .filter_map(|key| obj.get(key)?.as_array())
            .flatten()
        {
            let doc_name = first_non_empty_str(doc, &["filename", "title", "name"]);
            let Some(doc_body) = ["content", "text"]
                .iter()
                .filter_map(|key| doc.get(*key).map(extract_value_text))
                .find(|text| !text.trim().is_empty())
            else {
                continue;
            };
            let doc_body = doc_body.trim();
            if !seen.insert((doc_name, doc_body.to_owned())) {
                continue;
            }
            let content = match doc_name {
                Some(name) => format!("Project Document: {name}\n\n{doc_body}"),
                None => doc_body.to_string(),
            };
            let doc_ts = parse_timestamp_secs(doc.get("updated_at"))
                .or_else(|| parse_timestamp_secs(doc.get("created_at")))
                .unwrap_or(updated_at);
            turns.push(ImportedTurn {
                role: "user".to_string(),
                content,
                timestamp: doc_ts,
            });
        }

        if turns.is_empty() {
            continue;
        }

        let (source_id, digest) = source_id(
            "claude_export:project",
            obj,
            created,
            updated,
            raw_name,
            &turns,
        );
        let title = raw_name.map(|n| format!("Project: {n}"));
        out.push((
            ImportedConversation::from_turns(
                source_id,
                CLAUDE_EXPORT_ADAPTER_ID,
                title.as_deref(),
                "Claude Project",
                "owner".to_string(),
                created_at,
                updated_at,
                vec!["user".to_string(), "Claude".to_string()],
                turns,
            ),
            digest,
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
    if let Some(s) = first_non_empty_str(msg, &["text"]) {
        return s.to_string();
    }
    msg.get("content")
        .map(extract_value_text)
        .unwrap_or_default()
}
