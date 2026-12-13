//! Anthropic Claude web and desktop export (`conversations.json`, `projects.json`, `projects/*.json`, `.zip`) adapter.
//!
//! A Claude Project becomes one conversation: a turn is `user` only when the person typed it into
//! Claude in their own voice (`description`, `prompt_template`); uploaded material (`docs[]`)
//! becomes `note` turns so reference documents never write personal preferences.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use serde_json::value::RawValue;

use super::SourceTurns;
use super::zip::{ZipProbe, read_bounded_file, read_zip_entries_from_path, zip_contains};
use crate::chat_import::util::parse_timestamp;
use crate::chat_import::{
    CLAUDE_EXPORT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, SNIFF_HEAD_BYTES, extract_value_text, normalize_role, read_sniff_head,
    stable_hash_hex, util::file_mtime,
};

pub struct ClaudeExportAdapter;

impl ChatImportAdapter for ClaudeExportAdapter {
    fn descriptor(&self) -> ChatImportAdapterDescriptor {
        ChatImportAdapterDescriptor {
            adapter_id: CLAUDE_EXPORT_ADAPTER_ID.to_string(),
            display_name: "Claude".to_string(),
            subtitle: "Anthropic Claude web or desktop data export".to_string(),
            export_hint:
                "Claude -> Settings -> Privacy -> Export Data (.zip, export folder, conversations.json or projects.json)"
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
            return export_files_in(path).map_or(0, |files| {
                files
                    .iter()
                    .map(|file| self.sniff(file, &read_sniff_head(file).unwrap_or_default()))
                    .max()
                    .unwrap_or(0)
            });
        }
        if head.starts_with(b"PK\x03\x04") {
            let mut wrappers = HashSet::new();
            let matched = zip_contains(path, is_export_name, ZipProbe::Head, |name, data| {
                if data.len() == SNIFF_HEAD_BYTES && may_be_object(data) {
                    wrappers.insert(name.to_owned());
                }
                looks_like_conversation(data)
                    || (data.len() < SNIFF_HEAD_BYTES && looks_like_project(name, data))
            }) || zip_contains(
                path,
                |name| is_project_entry_name(name) || wrappers.contains(name),
                ZipProbe::Complete,
                looks_like_project,
            );
            return u8::from(matched) * 96;
        }
        if looks_like_conversation(head) {
            return 95;
        }
        let label = entry_label_for_path(path);
        if head.len() < SNIFF_HEAD_BYTES {
            return u8::from(looks_like_project(&label, head)) * 95;
        }
        let candidate = may_be_object(head)
            || (!label.eq_ignore_ascii_case("conversations.json")
                && head.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'['));
        u8::from(
            candidate
                && read_bounded_file(path).is_ok_and(|bytes| looks_like_project(&label, &bytes)),
        ) * 95
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let files = if path.is_dir() {
            export_files_in(path)?
        } else {
            vec![path.to_owned()]
        };
        let mut out = Vec::new();
        let mut matched = false;
        for file in files {
            let fallback_ts = file_mtime(&file);
            let mut parse = |name: &str, bytes: &[u8]| {
                out.extend(parse_anthropic_json(name, bytes, fallback_ts)?);
                Ok(())
            };
            if read_sniff_head(&file)?.starts_with(b"PK\x03\x04") {
                matched |= read_zip_entries_from_path(&file, is_export_name, parse)?;
            } else {
                parse(&entry_label_for_path(&file), &read_bounded_file(&file)?)
                    .map_err(|err: String| format!("{}: {err}", file.display()))?;
                matched = true;
            }
        }
        if !matched {
            return Err(format!(
                "no conversations.json, projects.json, or projects/*.json in {}",
                path.display()
            ));
        }
        Ok(dedupe_conversations(out))
    }
}

fn export_files_in(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut parents = vec![(dir.to_owned(), false)];
    let mut files = Vec::new();
    while let Some((parent, nested)) = parents.pop() {
        let error = |err| format!("reading directory {}: {err}", parent.display());
        let entries = fs::read_dir(&parent).map_err(error)?;
        for entry in entries {
            let path = entry.map_err(error)?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !nested && lower == "projects" {
                if fs::metadata(&path)
                    .map_err(|err| format!("reading {}: {err}", path.display()))?
                    .is_dir()
                {
                    parents.push((path, true));
                }
                continue;
            }
            let order = if nested && !name.starts_with('.') && lower.ends_with(".json") {
                1
            } else if !nested && matches!(lower.as_str(), "conversations.json" | "projects.json") {
                0
            } else if !nested
                && lower.ends_with(".zip")
                && (lower.starts_with("conversations-") || lower.starts_with("projects-"))
            {
                2
            } else {
                continue;
            };
            if fs::metadata(&path)
                .map_err(|err| format!("reading {}: {err}", path.display()))?
                .is_file()
            {
                files.push((order, path));
            }
        }
    }
    files.sort_unstable();
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

fn entry_label_for_path(path: &Path) -> String {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("projects"))
    {
        format!("projects/{file_name}")
    } else {
        file_name.to_string()
    }
}

fn is_export_name(name: &str) -> bool {
    if name.starts_with("__MACOSX/") || name.contains("/__MACOSX/") {
        return false;
    }
    name.rsplit('/')
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case("conversations.json"))
        || is_project_entry_name(name)
}

fn is_project_entry_name(name: &str) -> bool {
    if name.starts_with("__MACOSX/") || name.contains("/__MACOSX/") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower == "projects.json" || lower.ends_with("/projects.json") {
        return true;
    }
    let trimmed = lower
        .strip_prefix("projects/")
        .or_else(|| lower.rsplit_once("/projects/").map(|(_, rest)| rest));
    trimmed.is_some_and(|file| {
        !file.is_empty() && !file.contains('/') && !file.starts_with('.') && file.ends_with(".json")
    })
}

fn looks_like_conversation(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.contains("\"chat_messages\"") && text.contains("\"sender\"")
}

fn may_be_object(head: &[u8]) -> bool {
    matches!(
        head.iter().find(|b| !b.is_ascii_whitespace()),
        None | Some(b'{')
    )
}

fn looks_like_project(name: &str, bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Fields<'a> {
        #[serde(borrow)]
        uuid: Option<&'a RawValue>,
        docs: Option<&'a RawValue>,
        is_starter_project: Option<&'a RawValue>,
        prompt_template: Option<&'a RawValue>,
        is_private: Option<&'a RawValue>,
        description: Option<&'a RawValue>,
        projects: Option<&'a RawValue>,
        conversations: Option<&'a RawValue>,
    }
    let project_entry = is_project_entry_name(name);
    let is_str = |raw: Option<&RawValue>| raw.is_some_and(|v| v.get().starts_with('"'));
    let is_bool = |raw: Option<&RawValue>| raw.is_some_and(|v| matches!(v.get(), "true" | "false"));
    let matches = |fields: Fields<'_>, project_entry: bool| {
        is_str(fields.uuid)
            && (fields.docs.is_some_and(|docs| docs.get().starts_with('['))
                || is_bool(fields.is_starter_project)
                || (is_str(fields.prompt_template)
                    && (project_entry || is_bool(fields.is_private)))
                || (project_entry && is_str(fields.description)))
    };
    let array_matches = |bytes: &[u8], project_entry| {
        super::json::array_contains(bytes, |item| {
            serde_json::from_str::<Fields>(item.get())
                .is_ok_and(|fields| matches(fields, project_entry))
        })
    };
    match bytes.iter().find(|byte| !byte.is_ascii_whitespace()) {
        Some(b'[') => array_matches(bytes, project_entry),
        Some(b'{') => serde_json::from_slice::<Fields>(bytes).is_ok_and(|fields| {
            fn array(raw: Option<&RawValue>) -> Option<&str> {
                raw.map(RawValue::get).filter(|s| s.starts_with('['))
            }
            match (array(fields.conversations), array(fields.projects)) {
                (None, None) => matches(fields, project_entry),
                (chats, projects) => {
                    chats.is_some_and(|s| array_matches(s.as_bytes(), false))
                        || projects.is_some_and(|s| array_matches(s.as_bytes(), true))
                }
            }
        }),
        _ => false,
    }
}

fn dedupe_conversations(items: Vec<ImportedConversation>) -> Vec<ImportedConversation> {
    let mut index_by_id: HashMap<String, usize> = HashMap::with_capacity(items.len());
    let mut out: Vec<ImportedConversation> = Vec::with_capacity(items.len());
    let revision = |item: &ImportedConversation| {
        (
            item.updated_at,
            item.updated_at_subsec_nanos,
            item.message_count,
        )
    };
    for item in items {
        if let Some(&idx) = index_by_id.get(&item.source_id) {
            if revision(&item) > revision(&out[idx]) {
                out[idx] = item;
            }
        } else {
            index_by_id.insert(item.source_id.clone(), out.len());
            out.push(item);
        }
    }
    out
}

fn parse_anthropic_json(
    name: &str,
    bytes: &[u8],
    fallback_ts: std::time::Duration,
) -> Result<Vec<ImportedConversation>, String> {
    let root = super::json::parse(bytes).map_err(|e| format!("parsing Claude export JSON: {e}"))?;
    let array = |key: &str| root.get(key).and_then(Value::as_array).map(Vec::as_slice);
    let groups = match (array("conversations"), array("projects")) {
        (None, None) => {
            let bare = root
                .as_array()
                .map_or(std::slice::from_ref(&root), Vec::as_slice);
            [(bare, is_project_entry_name(name)), (&[][..], false)]
        }
        (chats, projects) => [
            (chats.unwrap_or_default(), false),
            (projects.unwrap_or_default(), true),
        ],
    };

    let mut out = Vec::new();
    for (conv, project) in groups
        .into_iter()
        .flat_map(|(items, project)| items.iter().map(move |item| (item, project)))
    {
        let Some(msgs) = conv.get("chat_messages").and_then(Value::as_array) else {
            out.extend(parse_project(conv, project, fallback_ts));
            continue;
        };
        let mut source = SourceTurns::default();
        for message in msgs {
            let role = normalize_role(
                message
                    .get("sender")
                    .or_else(|| message.get("role"))
                    .and_then(Value::as_str)
                    .unwrap_or("human"),
            );
            if role != "system" {
                let content = extract_claude_msg_text(message);
                if !content.trim().is_empty() {
                    source.push(
                        role,
                        content,
                        parse_timestamp(message.get("created_at")),
                        parse_timestamp(message.get("updated_at")),
                    );
                }
            }
        }
        let (dates, turns) = source.resolve(
            parse_timestamp(conv.get("created_at")),
            parse_timestamp(conv.get("updated_at")),
            fallback_ts,
        );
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
                stable_hash_hex(&format!("{}:{}", dates.0, turns[0].content))
            ),
        };
        let raw_name = conv
            .get("name")
            .or_else(|| conv.get("title"))
            .and_then(Value::as_str);
        out.push(ImportedConversation::from_dated_turns(
            source_id,
            CLAUDE_EXPORT_ADAPTER_ID,
            raw_name,
            "Claude Conversation",
            "owner".to_string(),
            dates,
            vec!["user".to_string(), "Claude".to_string()],
            turns,
        ));
    }
    Ok(out)
}

fn parse_project(
    project: &Value,
    project_entry: bool,
    fallback_ts: std::time::Duration,
) -> Option<ImportedConversation> {
    if project
        .get("is_starter_project")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    let has_project_marker = project_entry
        || project.get("is_private").is_some()
        || project.get("is_starter_project").is_some();
    if !project.get("prompt_template").is_some_and(|v| !v.is_null())
        && !project.get("docs").is_some_and(Value::is_array)
        && !(has_project_marker
            && text(project, "uuid").is_some()
            && text(project, "description").is_some())
    {
        return None;
    }
    fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    let parsed_created_at = parse_timestamp(project.get("created_at"));
    let mut source = SourceTurns::default();
    for (key, label) in [
        ("description", "Project description"),
        ("prompt_template", "Project instructions"),
    ] {
        if let Some(body) = text(project, key) {
            source.push("user".into(), format!("{label}\n\n{body}"), None, None);
        }
    }
    for doc in project
        .get("docs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(content) = text(doc, "content") else {
            continue;
        };
        let filename = ["file_name", "filename", "name"]
            .into_iter()
            .find_map(|key| text(doc, key))
            .unwrap_or("Untitled");
        source.push(
            "note".into(),
            format!("Project knowledge: {filename}\n\n{content}"),
            parse_timestamp(doc.get("created_at")),
            parse_timestamp(doc.get("updated_at")),
        );
    }
    let (dates, turns) = source.resolve(
        parsed_created_at,
        parse_timestamp(project.get("updated_at")),
        fallback_ts,
    );
    if turns.is_empty() {
        return None;
    }

    let name = text(project, "name");
    let source_id = match text(project, "uuid") {
        Some(id) => format!("claude_export:project:{id}"),
        None => format!(
            "claude_export:project:{}",
            stable_hash_hex(&format!(
                "{}:{}:{}",
                parsed_created_at.unwrap_or_default().as_secs(),
                name.unwrap_or_default(),
                turns[0].content
            ))
        ),
    };
    Some(ImportedConversation::from_dated_turns(
        source_id,
        CLAUDE_EXPORT_ADAPTER_ID,
        Some(name.unwrap_or("Claude Project")),
        "Claude Project",
        "owner".to_string(),
        dates,
        vec!["owner".to_string()],
        turns,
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
