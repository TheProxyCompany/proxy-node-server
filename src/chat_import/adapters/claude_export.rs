//! Anthropic Claude web and desktop export (`conversations.json`, `projects.json`, `projects/*.json`, `.zip`) adapter.
//!
//! A Claude Project becomes one conversation: a turn is `user` only when the person typed it into
//! Claude in their own voice (`description`, `prompt_template`); uploaded material (`docs[]`)
//! becomes `note` turns so reference documents never write personal preferences.

mod entries;
mod identity;
mod projects;

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use serde_json::value::RawValue;

use self::entries::{export_files_in, is_export_name};
use self::identity::{Record, anonymous_id, dedupe_conversations};
use super::SourceTurns;
use super::zip::{ZipProbe, read_bounded_file, read_zip_entries_from_path, zip_contains};
use crate::chat_import::util::parse_timestamp;
use crate::chat_import::{
    CLAUDE_EXPORT_ADAPTER_ID, ChatImportAdapter, ChatImportAdapterDescriptor, ChatImportSourceKind,
    ImportedConversation, ImportedTurn, SNIFF_HEAD_BYTES, extract_value_text, normalize_role,
    read_sniff_head, stable_hash_hex, util::file_mtime,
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
            let matched = zip_contains(path, is_export_name, ZipProbe::Head, matches_head)
                || zip_contains(path, is_export_name, ZipProbe::Complete, |name, bytes| {
                    looks_like_export(name, bytes, false)
                });
            return u8::from(matched) * 96;
        }
        let label = entries::entry_label(path);
        u8::from(
            matches_head(&label, head)
                || (head.len() == SNIFF_HEAD_BYTES
                    && matches!(head.trim_ascii_start().first(), None | Some(b'{' | b'['))
                    && read_bounded_file(path)
                        .is_ok_and(|bytes| looks_like_export(&label, &bytes, false))),
        ) * 95
    }

    fn parse_conversations(&self, path: &Path) -> Result<Vec<ImportedConversation>, String> {
        let files = if path.is_dir() {
            export_files_in(path)?
        } else {
            vec![path.to_owned()]
        };
        let mut out = Vec::new();
        let mut projects = projects::Projects::default();
        let mut matched = false;
        for file in files {
            let fallback_ts = file_mtime(&file);
            let mut parse = |name: &str, bytes: &[u8]| {
                parse_anthropic_json(name, bytes, fallback_ts, &mut projects, &mut out)
            };
            if read_sniff_head(&file)?.starts_with(b"PK\x03\x04") {
                matched |= read_zip_entries_from_path(&file, is_export_name, parse)?;
            } else {
                parse(&entries::entry_label(&file), &read_bounded_file(&file)?)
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
        out.extend(projects.conversations());
        Ok(dedupe_conversations(out))
    }
}

fn matches_head(name: &str, head: &[u8]) -> bool {
    looks_like_export(name, head, head.len() == SNIFF_HEAD_BYTES)
}

fn looks_like_export(name: &str, bytes: &[u8], partial: bool) -> bool {
    #[derive(serde::Deserialize)]
    struct Text<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);
    #[derive(serde::Deserialize)]
    struct Document<'a> {
        #[serde(borrow)]
        content: Text<'a>,
    }
    #[derive(serde::Deserialize)]
    struct Fields<'a> {
        #[serde(borrow)]
        uuid: Option<&'a RawValue>,
        docs: Option<&'a RawValue>,
        is_starter_project: Option<&'a RawValue>,
        prompt_template: Option<&'a RawValue>,
        is_private: Option<&'a RawValue>,
        description: Option<&'a RawValue>,
        name: Option<&'a RawValue>,
        projects: Option<&'a RawValue>,
        conversations: Option<&'a RawValue>,
        chat_messages: Option<&'a RawValue>,
    }
    fn array(raw: Option<&RawValue>) -> Option<&str> {
        raw.map(RawValue::get).filter(|s| s.starts_with('['))
    }
    let project_entry = entries::is_entry(name);
    let is_str = |raw: Option<&RawValue>| raw.is_some_and(|v| v.get().starts_with('"'));
    let has_text = |raw: Option<&RawValue>| {
        raw.and_then(|v| serde_json::from_str::<Text>(v.get()).ok())
            .is_some_and(|text| !text.0.trim().is_empty())
    };
    let is_bool = |raw: Option<&RawValue>| raw.is_some_and(|v| matches!(v.get(), "true" | "false"));
    let matches = |fields: Fields<'_>, project_entry: bool| {
        let messages = array(fields.chat_messages);
        if messages.is_some_and(|messages| {
            super::json::array_contains(messages.as_bytes(), |item| {
                serde_json::from_str::<Value>(item.get()).is_ok_and(|msg| {
                    sender(&msg).is_some_and(|role| !role.trim().is_empty())
                        && message_turn(&msg).is_some()
                })
            })
        }) {
            return true;
        }
        let docs = array(fields.docs);
        if messages.is_some() && !project_entry && docs.is_none() {
            return false;
        }
        if has_text(fields.uuid) {
            return docs.is_some()
                || is_bool(fields.is_starter_project)
                || (is_str(fields.prompt_template)
                    && (project_entry || is_bool(fields.is_private)))
                || (project_entry
                    && (is_str(fields.description)
                        || is_str(fields.name)
                        || is_bool(fields.is_private)));
        }
        project_entry
            && !fields.is_starter_project.is_some_and(|v| v.get() == "true")
            && (docs.is_some() || is_str(fields.prompt_template))
            && (has_text(fields.prompt_template)
                || has_text(fields.description)
                || docs.is_some_and(|docs| {
                    super::json::array_contains(docs.as_bytes(), |item| {
                        serde_json::from_str::<Document>(item.get())
                            .is_ok_and(|doc| !doc.content.0.trim().is_empty())
                    })
                }))
    };
    let array_matches = |bytes: &[u8], project_entry| {
        super::json::array_contains(bytes, |item| {
            serde_json::from_str::<Fields>(item.get())
                .is_ok_and(|fields| matches(fields, project_entry))
        })
    };
    let bytes = bytes.trim_ascii_start();
    if partial {
        let Some(tail) = bytes.strip_prefix(b"[") else {
            return false;
        };
        let mut records = serde_json::Deserializer::from_slice(tail).into_iter::<Fields>();
        return records
            .next()
            .is_some_and(|first| first.is_ok_and(|fields| matches(fields, project_entry)))
            && matches!(
                tail[records.byte_offset()..].trim_ascii_start().first(),
                Some(b',' | b']')
            );
    }
    match bytes.first() {
        Some(b'[') => array_matches(bytes, project_entry),
        Some(b'{') => serde_json::from_slice::<Fields>(bytes).is_ok_and(|fields| {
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

type Dates = (Option<Duration>, Option<Duration>, Duration);
fn parse_anthropic_json(
    name: &str,
    bytes: &[u8],
    fallback_ts: Duration,
    projects: &mut projects::Projects,
    out: &mut Vec<Record>,
) -> Result<(), String> {
    let root = super::json::parse(bytes).map_err(|e| format!("parsing Claude export JSON: {e}"))?;
    let array = |key: &str| root.get(key).and_then(Value::as_array).map(Vec::as_slice);
    let groups = match (array("conversations"), array("projects")) {
        (None, None) => {
            let bare = root
                .as_array()
                .map_or(std::slice::from_ref(&root), Vec::as_slice);
            [(bare, entries::is_entry(name)), (&[][..], false)]
        }
        (chats, entries) => [
            (chats.unwrap_or_default(), false),
            (entries.unwrap_or_default(), true),
        ],
    };

    for (items, project_entry) in groups {
        for conv in items {
            let messages = conv.get("chat_messages").and_then(Value::as_array);
            if project_entry || messages.is_none() || conv.get("docs").is_some_and(Value::is_array)
            {
                projects.collect(conv, project_entry, fallback_ts);
            }
            if let Some(chat) = messages.and_then(|msgs| conversation(conv, msgs, fallback_ts)) {
                out.push(chat);
            }
        }
    }
    Ok(())
}

fn sender(msg: &Value) -> Option<&str> {
    msg.get("sender")
        .or_else(|| msg.get("role"))
        .and_then(Value::as_str)
}

fn message_turn(msg: &Value) -> Option<(String, String)> {
    let role = normalize_role(sender(msg).unwrap_or("human"));
    if role == "system" {
        return None;
    }
    let text = extract_claude_msg_text(msg);
    (!text.trim().is_empty()).then_some((role, text))
}

fn conversation(conv: &Value, msgs: &[Value], fallback_ts: Duration) -> Option<Record> {
    let text = |key, alt| {
        conv.get(key)
            .or_else(|| conv.get(alt))
            .and_then(Value::as_str)
    };
    let id = text("uuid", "id").map(str::trim).filter(|s| !s.is_empty());
    let mut source = SourceTurns::for_export(id.is_none());
    for message in msgs {
        if let Some((role, content)) = message_turn(message) {
            source.push(
                role,
                content,
                parse_timestamp(message.get("created_at")),
                parse_timestamp(message.get("updated_at")),
            );
        }
    }
    let date = |key: &str| parse_timestamp(conv.get(key));
    let dates = (date("created_at"), date("updated_at"), fallback_ts);
    record(id, text("name", "title"), source, dates, false)
}

fn record(
    id: Option<&str>,
    name: Option<&str>,
    mut source: SourceTurns,
    (created, updated, fallback): Dates,
    project: bool,
) -> Option<Record> {
    let start = created.or(source.earliest);
    let turn_dates = source.source_dates.take().unwrap_or_default();
    let (dates, turns) = source.resolve(created, updated, fallback);
    let first = turns.first()?;
    let anonymous = id
        .is_none()
        .then(|| (name.unwrap_or_default().trim().to_owned(), start));
    let seconds = created.unwrap_or_default().as_secs();
    let primary = || stable_hash_hex(&format!("{seconds}:{}", first.content));
    let id = id.map_or_else(primary, str::to_owned);
    let (prefix, title, participants) = if project {
        ("project:", "Claude Project", vec!["owner".into()])
    } else {
        (
            "",
            "Claude Conversation",
            vec!["user".into(), "Claude".into()],
        )
    };
    let mut item = ImportedConversation::from_dated_turns(
        format!("claude_export:{prefix}{id}"),
        CLAUDE_EXPORT_ADAPTER_ID,
        name.or_else(|| project.then_some(title)),
        title,
        "owner".into(),
        dates,
        participants,
        turns,
    );
    if let Some((name, start)) = &anonymous {
        item.synthetic_source_id = true;
        item.import_snapshot = Some(crate::chat_import::ImportSnapshot {
            fingerprint: anonymous_id(start.or(updated), Some(name), &item.turns),
            creation_nanos: created.map(|date| date.subsec_nanos()),
            turn_dates,
            unique_title_id: (!name.is_empty()).then(|| anonymous_id(created, Some(name), &[])),
            same_title_prefix_turns: None,
            unique_prefix_turns: None,
        });
    }
    Some((item, anonymous))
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
