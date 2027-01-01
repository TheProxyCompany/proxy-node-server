//! Anthropic Claude web and desktop export (`conversations.json`, `projects.json`, `projects/*.json`, `.zip`) adapter.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::read_zip_entries;
use crate::chat_import::{
    CLAUDE_EXPORT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, ImportedTurn, SNIFF_HEAD_BYTES, extract_value_text, normalize_role,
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
        if path.is_dir() || head.starts_with(b"PK\x03\x04") {
            return bundle_entries(path, true)
                .unwrap_or_default()
                .iter()
                .map(|(name, bytes)| sniff_json(name, bytes))
                .max()
                .unwrap_or(0);
        }
        sniff_json(&path.to_string_lossy(), head)
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let mut records = Vec::new();
        for (name, bytes) in bundle_entries(path, false)? {
            records.extend(parse_part(&name, &bytes)?);
        }
        Ok(disambiguate_source_ids(records))
    }
}

fn sniff_json(name: &str, head: &[u8]) -> u8 {
    let text = String::from_utf8_lossy(&head[..head.len().min(SNIFF_HEAD_BYTES)]);
    if text.contains("\"chat_messages\"") && text.contains("\"sender\"") {
        95
    } else if text.contains("\"prompt_template\"")
        || text.contains("\"is_starter_project\"")
        || ((text.contains("\"docs\"") || text.contains("\"files\""))
            && ["\"is_private\"", "\"creator\"", "\"uuid\""]
                .iter()
                .any(|k| text.contains(k)))
        || (is_projects_name(name) && (text.contains("\"name\"") || text.contains("\"title\"")))
    {
        94
    } else {
        0
    }
}

fn normalized(name: &str) -> String {
    let name = name.replace('\\', "/");
    let mut rest = name.trim_start_matches('/');
    while let Some(next) = rest.strip_prefix("./") {
        rest = next.trim_start_matches('/');
    }
    rest.to_owned()
}

fn ignored(part: &str) -> bool {
    part.starts_with('.') || part.eq_ignore_ascii_case("__MACOSX")
}

fn is_projects_name(name: &str) -> bool {
    let mut parts = name.rsplit(['/', '\\']);
    let file = parts.next().unwrap_or_default().to_ascii_lowercase();
    file.ends_with(".json")
        && (file.starts_with("projects")
            || parts
                .next()
                .is_some_and(|p| p.eq_ignore_ascii_case("projects")))
}

fn is_export_entry(name: &str) -> bool {
    let file = name
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    !name.split('/').any(ignored)
        && name.split('/').count() <= 16
        && (is_projects_name(name)
            || (file.starts_with("conversations") && file.ends_with(".json")))
}

fn export_files(root: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    let mut dirs = vec![(String::new(), root.to_owned(), 1)];
    while let Some((prefix, dir, depth)) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = normalized(&format!("{prefix}{}", entry.file_name().to_string_lossy()));
            if name.split('/').any(ignored) {
                continue;
            }
            let ty = entry.file_type()?;
            if ty.is_dir() && depth < 16 {
                dirs.push((format!("{name}/"), entry.path(), depth + 1));
            } else if ty.is_file() && is_export_entry(&name) {
                files.push((name, entry.path()));
            }
        }
    }
    Ok(files)
}

fn bundle_entries(path: &Path, sniff: bool) -> Result<Vec<(String, Vec<u8>)>, String> {
    let read = |p: &Path| fs::read(p).map_err(|e| format!("reading {}: {e}", p.display()));
    let mut entries = if path.is_dir() {
        let read_file = if sniff { read_sniff_head } else { read };
        export_files(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?
            .into_iter()
            .map(|(name, file)| Ok((name, read_file(&file)?)))
            .collect::<Result<Vec<_>, String>>()?
    } else {
        let raw = read(path)?;
        if raw.starts_with(b"PK\x03\x04") {
            let mut entries = read_zip_entries(&raw, |name| is_export_entry(&normalized(name)))?;
            for (name, _) in &mut entries {
                *name = normalized(name);
            }
            entries
        } else if raw.starts_with(b"PK\x05\x06")
            && raw.len() >= 22
            && raw[4..20] == [0; 16]
            && raw.len() == 22 + u16::from_le_bytes([raw[20], raw[21]]) as usize
        {
            Vec::new()
        } else {
            vec![(path.to_string_lossy().into_owned(), raw)]
        }
    };
    entries.sort_unstable();
    Ok(entries)
}

fn parse_part(name: &str, raw: &[u8]) -> Result<Vec<(ImportedConversation, String)>, String> {
    let root: Value =
        serde_json::from_slice(raw).map_err(|e| format!("parsing Claude export JSON: {e}"))?;
    let items = root
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&root));
    if root["projects"].is_array() || root["conversations"].is_array() {
        let records = |key: &str| {
            root.get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        };
        return Ok(records("conversations")
            .filter_map(conversation)
            .chain(records("projects").filter_map(project))
            .collect());
    }
    Ok(items
        .iter()
        .filter_map(|item| {
            if item["chat_messages"].is_array() {
                conversation(item)
            } else if is_projects_name(name)
                || [
                    "prompt_template",
                    "docs",
                    "files",
                    "is_starter_project",
                    "is_private",
                ]
                .iter()
                .any(|k| item.get(*k).is_some())
            {
                project(item)
            } else {
                None
            }
        })
        .collect())
}

fn first_non_empty_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        obj.get(*key)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

#[derive(Clone, Copy, Default)]
struct Dates<'a> {
    created: Option<&'a Value>,
    updated: Option<&'a Value>,
}
impl<'a> Dates<'a> {
    fn of(v: &'a Value) -> Self {
        Self {
            created: v.get("created_at"),
            updated: v.get("updated_at"),
        }
    }
    fn start(self) -> Option<u64> {
        parse_timestamp_secs(self.created)
    }
    fn end(self) -> Option<u64> {
        parse_timestamp_secs(self.updated)
    }
    fn fill(&mut self, other: Self) {
        if self.start().is_none() {
            self.created = other.created;
        }
        if self.end().is_none() {
            self.updated = other.updated;
        }
    }
    fn hash(self, hash: &mut Sha256) {
        for date in [self.created, self.updated] {
            hash_field(
                hash,
                &date
                    .filter(|v| !v.is_null())
                    .map(Value::to_string)
                    .unwrap_or_default(),
            );
        }
    }
}
fn hash_field(hash: &mut Sha256, field: &str) {
    hash.update((field.len() as u64).to_be_bytes());
    hash.update(field.as_bytes());
}
struct Turn<'a> {
    role: String,
    content: String,
    dates: Dates<'a>,
}
fn record(
    obj: &Value,
    project: bool,
    turns: Vec<Turn<'_>>,
    overview: Option<String>,
) -> (ImportedConversation, String) {
    let dates = Dates::of(obj);
    let time = |t: &Turn<'_>| {
        if project {
            t.dates.end().or_else(|| t.dates.start())
        } else {
            t.dates.start().or_else(|| t.dates.end())
        }
    };
    let times = turns.iter().filter_map(time);
    let start = dates.start().or_else(|| times.clone().min()).unwrap_or(0);
    let end = dates
        .end()
        .or_else(|| times.max())
        .unwrap_or(start)
        .max(start);
    let prefix = if project {
        "claude_export:project"
    } else {
        "claude_export"
    };
    let name = first_non_empty_str(obj, &["name", "title"]);
    let mut hash = Sha256::new();
    hash_field(&mut hash, prefix);
    dates.hash(&mut hash);
    hash_field(&mut hash, name.unwrap_or_default());
    let mut imported = Vec::new();
    let mut push = |role: String, content: String, timestamp: u64, dates: Dates| {
        hash_field(&mut hash, &role);
        hash_field(&mut hash, &content);
        hash.update(timestamp.to_be_bytes());
        dates.hash(&mut hash);
        imported.push(ImportedTurn {
            role,
            content,
            timestamp,
        });
    };
    if let Some(content) = overview {
        push("user".into(), content, start, Dates::default());
    }
    for t in turns {
        let ts = time(&t).unwrap_or(if project { end } else { start });
        push(t.role, t.content, ts, t.dates);
    }
    let digest = format!("{:x}", hash.finalize());
    let id = first_non_empty_str(obj, &["uuid", "id"]).unwrap_or(&digest[..24]);
    let project_title = name.filter(|_| project).map(|n| format!("Project: {n}"));
    (
        ImportedConversation::from_turns(
            format!("{prefix}:{id}"),
            CLAUDE_EXPORT_ADAPTER_ID,
            project_title.as_deref().or(name),
            if project {
                "Claude Project"
            } else {
                "Claude Conversation"
            },
            "owner".into(),
            start,
            end,
            vec!["user".into(), "Claude".into()],
            imported,
        ),
        digest,
    )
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

fn conversation(obj: &Value) -> Option<(ImportedConversation, String)> {
    let turns: Vec<_> = obj
        .get("chat_messages")?
        .as_array()?
        .iter()
        .filter_map(|m| {
            let role =
                normalize_role(first_non_empty_str(m, &["sender", "role"]).unwrap_or("human"));
            if role == "system" {
                return None;
            }
            let content = extract_claude_msg_text(m);
            (!content.trim().is_empty()).then(|| Turn {
                role,
                content,
                dates: Dates::of(m),
            })
        })
        .collect();
    (!turns.is_empty()).then(|| record(obj, false, turns, None))
}

fn project(obj: &Value) -> Option<(ImportedConversation, String)> {
    if obj["is_starter_project"].as_bool() == Some(true) {
        return None;
    }
    let description = first_non_empty_str(obj, &["description"]);
    let prompt = first_non_empty_str(obj, &["prompt_template"]);
    let mut docs: Vec<Option<(Option<&str>, String, Dates)>> = Vec::new();
    let mut ids = HashMap::new();
    let mut contents = HashMap::new();
    for doc in ["docs", "files"]
        .into_iter()
        .filter_map(|k| obj[k].as_array())
        .flatten()
    {
        let Some(body) = ["content", "extracted_content", "text"]
            .into_iter()
            .filter_map(|k| doc.get(k).map(extract_value_text))
            .find(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let body = body.trim().to_owned();
        let name = first_non_empty_str(doc, &["filename", "file_name", "title", "name"]);
        let dates = Dates::of(doc);
        let id = first_non_empty_str(doc, &["uuid"]);
        let key = (name, body.clone());
        let by_id = id.and_then(|id| ids.get(id).copied());
        let by_content = contents.get(&key).copied();
        let mut index = by_id.or(by_content).unwrap_or(docs.len());
        if index == docs.len() {
            docs.push(Some((name, body, dates)));
        }
        let mut other = by_content;
        loop {
            if let Some(second) = other.filter(|&i| i != index) {
                let drop = index.max(second);
                index = index.min(second);
                let (alias, _, alias_dates) = docs[drop].take().unwrap();
                let (saved, _, saved_dates) = docs[index].as_mut().unwrap();
                *saved = saved.or(alias);
                saved_dates.fill(alias_dates);
                for slot in ids.values_mut().chain(contents.values_mut()) {
                    if *slot == drop {
                        *slot = index;
                    }
                }
            }
            let (saved, text, saved_dates) = docs[index].as_mut().unwrap();
            *saved = saved.or(name);
            saved_dates.fill(dates);
            other = contents.insert((*saved, text.clone()), index);
            if other.is_none_or(|i| i == index) {
                break;
            }
        }
        if let Some(id) = id {
            ids.insert(id, index);
        }
        contents.insert(key, index);
    }
    if description.is_none() && prompt.is_none() && docs.is_empty() {
        return None;
    }
    let sections: Vec<_> = [
        first_non_empty_str(obj, &["name", "title"]).map(|s| format!("Claude Project: {s}")),
        description.map(|s| format!("Description:\n{s}")),
        prompt.map(|s| format!("Custom Instructions:\n{s}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let turns = docs
        .into_iter()
        .flatten()
        .map(|(name, body, dates)| Turn {
            role: "user".into(),
            content: match name {
                Some(n) => format!("Project Document: {n}\n\n{body}"),
                None => body,
            },
            dates,
        })
        .collect();
    Some(record(
        obj,
        true,
        turns,
        (!sections.is_empty()).then(|| sections.join("\n\n")),
    ))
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
