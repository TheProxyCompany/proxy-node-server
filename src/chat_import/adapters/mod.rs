//! Built-in [`crate::chat_import::ChatImportAdapter`] implementations, pure-Rust PKZIP
//! reader, and SQLite introspection helpers.

pub mod chatgpt;
pub mod claude_code;
pub mod claude_export;
pub mod codex;
pub mod hermes;
mod json;
pub mod markdown_jsonl;
pub mod proxy_threads;
mod zip;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::chat_import::{
    CLAUDE_CODE_ADAPTER_ID, CODEX_ADAPTER_ID, HERMES_ADAPTER_ID, ImportedConversation,
    ImportedTurn, PROXY_THREADS_ADAPTER_ID, util::file_mtime,
};

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
#[derive(Clone, Copy)]
pub(crate) enum ProviderFilter {
    NativeProxy,
    External(&'static [&'static str]),
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
#[derive(Clone, Copy)]
pub(crate) struct ProxyDbAdapterSpec {
    pub adapter_id: &'static str,
    pub filter: ProviderFilter,
    pub default_title: &'static str,
    pub default_participants: &'static [&'static str],
    pub fixed_owner_scope: bool,
    pub make_source_id: fn(&str, Option<&str>) -> String,
}

fn strip_ext_id<'a>(cid: &'a str, ext_sid: Option<&'a str>, prefixes: &[&str]) -> &'a str {
    let raw = ext_sid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cid.trim());
    for p in prefixes {
        if let Some(rest) = raw.strip_prefix(p) {
            return rest;
        }
    }
    raw
}

fn proxy_native_source_id(cid: &str, _: Option<&str>) -> String {
    format!("proxy_threads:{cid}")
}

fn hermes_proxy_source_id(cid: &str, ext_sid: Option<&str>) -> String {
    let raw = ext_sid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cid.trim());
    if raw.starts_with("hermes:session:") || raw.starts_with("hermes:facts:") {
        return raw.to_string();
    }
    let s = strip_ext_id(cid, ext_sid, &["hermes:", "hermes-agent:", "ext.hermes."]);
    format!("hermes:session:{s}")
}

fn claude_code_proxy_source_id(cid: &str, ext_sid: Option<&str>) -> String {
    let s = strip_ext_id(
        cid,
        ext_sid,
        &[
            "claude_code:",
            "claude-code:",
            "ext.claude_code.",
            "ext.claude-code.",
        ],
    );
    format!("claude_code:{s}")
}

fn codex_proxy_source_id(cid: &str, ext_sid: Option<&str>) -> String {
    let s = strip_ext_id(cid, ext_sid, &["codex:", "ext.codex."]);
    format!("codex:{s}")
}

pub(crate) const HERMES_PROVIDERS: &[&str] = &["hermes", "hermes-agent"];
pub(crate) const CLAUDE_CODE_PROVIDERS: &[&str] = &["claude_code", "claude-code"];
pub(crate) const CODEX_PROVIDERS: &[&str] = &["codex"];

pub(crate) const PROXY_NATIVE_SPEC: ProxyDbAdapterSpec = ProxyDbAdapterSpec {
    adapter_id: PROXY_THREADS_ADAPTER_ID,
    filter: ProviderFilter::NativeProxy,
    default_title: "",
    default_participants: &["owner", "Proxy"],
    fixed_owner_scope: false,
    make_source_id: proxy_native_source_id,
};

pub(crate) const HERMES_MESH_SPEC: ProxyDbAdapterSpec = ProxyDbAdapterSpec {
    adapter_id: HERMES_ADAPTER_ID,
    filter: ProviderFilter::External(HERMES_PROVIDERS),
    default_title: "Hermes Session",
    default_participants: &["user", "Hermes"],
    fixed_owner_scope: true,
    make_source_id: hermes_proxy_source_id,
};

pub(crate) const CLAUDE_CODE_MESH_SPEC: ProxyDbAdapterSpec = ProxyDbAdapterSpec {
    adapter_id: CLAUDE_CODE_ADAPTER_ID,
    filter: ProviderFilter::External(CLAUDE_CODE_PROVIDERS),
    default_title: "Claude Code Session",
    default_participants: &["user", "Claude Code"],
    fixed_owner_scope: true,
    make_source_id: claude_code_proxy_source_id,
};

pub(crate) const CODEX_MESH_SPEC: ProxyDbAdapterSpec = ProxyDbAdapterSpec {
    adapter_id: CODEX_ADAPTER_ID,
    filter: ProviderFilter::External(CODEX_PROVIDERS),
    default_title: "Codex Session",
    default_participants: &["user", "Codex"],
    fixed_owner_scope: true,
    make_source_id: codex_proxy_source_id,
};

#[derive(Default)]
struct SourceTurns {
    turns: Vec<ImportedTurn>,
    source_dates: Option<Vec<super::SourceTurnDates>>,
    earliest: Option<Duration>,
    latest: Option<Duration>,
    undated: Vec<usize>,
}

impl SourceTurns {
    fn for_export(anonymous: bool) -> Self {
        Self {
            source_dates: anonymous.then(Vec::new),
            ..Self::default()
        }
    }

    fn push(
        &mut self,
        role: String,
        content: String,
        created: Option<Duration>,
        updated: Option<Duration>,
    ) {
        let timestamp = created.max(updated);
        if let Some(dates) = &mut self.source_dates {
            dates.push(created.or(updated).zip(timestamp).map(|(origin, latest)| {
                [origin, latest].map(|date| (date.as_secs(), date.subsec_nanos()))
            }));
        }
        if let Some(start) = created.or(updated) {
            self.earliest = Some(self.earliest.map_or(start, |prev| prev.min(start)));
            self.latest = self.latest.max(timestamp);
        } else {
            self.undated.push(self.turns.len());
        }
        self.turns.push(ImportedTurn {
            role,
            content,
            timestamp: timestamp.unwrap_or_default().as_secs(),
        });
    }

    fn resolve(
        mut self,
        created: Option<Duration>,
        updated: Option<Duration>,
        fallback: Duration,
    ) -> ((u64, Duration), Vec<ImportedTurn>) {
        let start = created.or(self.earliest).or(updated).unwrap_or(fallback);
        let end = created.max(updated).max(self.latest).unwrap_or(start);
        for index in self.undated {
            self.turns[index].timestamp = start.as_secs();
        }
        ((start.as_secs(), end), self.turns)
    }
}

#[cfg(feature = "sqlite")]
fn sql_date(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Option<Duration>> {
    use super::util::{epoch_duration, parse_date};
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(column)? {
        ValueRef::Integer(value) => u64::try_from(value)
            .ok()
            .map(|whole| epoch_duration(whole, 0)),
        ValueRef::Real(value) => parse_date(&value.to_string()),
        ValueRef::Text(text) => std::str::from_utf8(text).ok().and_then(parse_date),
        _ => None,
    })
}

#[cfg(feature = "sqlite")]
fn query_source_turns(stmt: &mut rusqlite::Statement<'_>, id: &str) -> Result<SourceTurns, String> {
    stmt.query([id])
        .and_then(|mut rows| {
            let mut turns = SourceTurns::default();
            while let Some(row) = rows.next()? {
                let role = crate::chat_import::normalize_role(&row.get::<_, String>(0)?);
                let content: String = row.get(1)?;
                if role != "system" && !content.trim().is_empty() {
                    let timestamp = sql_date(row, 3)?;
                    turns.push(
                        role,
                        content.trim().to_string(),
                        sql_date(row, 2)?.or(timestamp),
                        timestamp.max(sql_date(row, 4)?),
                    );
                }
            }
            Ok(turns)
        })
        .map_err(|err| format!("reading turns for {id}: {err}"))
}

#[derive(Default)]
struct TurnTimestamps {
    earliest: Option<Duration>,
    last_explicit: Duration,
    latest: Duration,
}

impl TurnTimestamps {
    fn inherit(&mut self, timestamp: Option<Duration>) -> u64 {
        if let Some(date) = timestamp {
            self.earliest = Some(self.earliest.map_or(date, |start| start.min(date)));
            self.latest = self.latest.max(date);
            self.last_explicit = date;
        }
        self.last_explicit.as_secs()
    }

    fn dates(
        self,
        turns: &mut [ImportedTurn],
        path: &Path,
        created: Option<Duration>,
    ) -> (u64, Duration) {
        if let Some(start) = created.or(self.earliest) {
            (start.as_secs(), self.latest.max(start))
        } else {
            let date = file_mtime(path);
            for turn in turns {
                turn.timestamp = date.as_secs();
            }
            (date.as_secs(), date)
        }
    }
}

#[cfg(feature = "sqlite")]
fn has_sqlite_table(conn: &rusqlite::Connection, path: &Path, name: &str) -> Result<bool, String> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        [name],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|err| format!("reading SQLite schema {}: {err}", path.display()))
}

#[cfg(feature = "sqlite")]
pub(crate) fn sqlite_table_columns(conn: &rusqlite::Connection, table: &str) -> Vec<String> {
    conn.prepare(&format!("PRAGMA table_info(\"{table}\")"))
        .and_then(|mut st| {
            Ok(st
                .query_map([], |r| r.get::<_, String>(1))?
                .filter_map(Result::ok)
                .collect())
        })
        .unwrap_or_default()
}

#[cfg(feature = "sqlite")]
pub(crate) fn sqlite_opt_col(cols: &[String], candidates: &[&str], prefix: &str) -> String {
    candidates
        .iter()
        .find(|&&c| cols.iter().any(|existing| existing == c))
        .map(|column| format!("{prefix}\"{column}\""))
        .unwrap_or_else(|| "NULL".to_string())
}

pub(crate) fn mesh_resolve_source(
    custom_path: Option<&Path>,
    local_default: Option<PathBuf>,
    data_root: Option<&Path>,
    providers: &'static [&'static str],
) -> Result<(Option<String>, bool), String> {
    if let Some(explicit) = custom_path {
        if !explicit.exists() {
            return Err(format!(
                "import path does not exist: {}",
                explicit.display()
            ));
        }
        return Ok((Some(explicit.to_string_lossy().into_owned()), true));
    }
    if let Some(ref local) = local_default
        && local.exists()
    {
        return Ok((Some(local.to_string_lossy().into_owned()), true));
    }
    if proxy_threads::proxy_db_has_provider(data_root, providers)
        && let Some(db) = proxy_threads::resolve_proxy_db_path(data_root)
    {
        return Ok((Some(db.to_string_lossy().into_owned()), true));
    }
    Ok((
        local_default.map(|p| p.to_string_lossy().into_owned()),
        false,
    ))
}

fn is_auto_or_default_target(
    custom_path: Option<&Path>,
    local_default: Option<&Path>,
    proxy_db: Option<&Path>,
) -> bool {
    custom_path.is_none()
        || (custom_path.is_some() && (custom_path == local_default || custom_path == proxy_db))
}

pub(crate) fn mesh_load_conversations<F>(
    custom_path: Option<&Path>,
    local_default: Option<PathBuf>,
    data_root: Option<&Path>,
    providers: &'static [&'static str],
    spec: &ProxyDbAdapterSpec,
    selected: Option<&HashSet<String>>,
    load_local: F,
) -> Result<Vec<ImportedConversation>, String>
where
    F: FnOnce(&Path, Option<&HashSet<String>>) -> Result<Vec<ImportedConversation>, String>,
{
    let proxy_db = proxy_threads::resolve_proxy_db_path(data_root);
    if !is_auto_or_default_target(custom_path, local_default.as_deref(), proxy_db.as_deref()) {
        let explicit = custom_path.expect("checked non-none custom_path");
        if !explicit.exists() {
            return Err(format!(
                "import path does not exist: {}",
                explicit.display()
            ));
        }
        if proxy_threads::is_proxy_db_file(explicit) {
            return proxy_threads::parse_proxy_db_for_spec(explicit, spec, selected);
        }
        let mut convs = load_local(explicit, selected)?;
        if let Some(sel) = selected {
            convs.retain(|c| sel.contains(&c.source_id));
        }
        return Ok(convs);
    }

    let local_existing = local_default.as_deref().filter(|p| p.exists());
    let has_mesh = proxy_threads::proxy_db_has_provider(data_root, providers);
    if local_existing.is_none() && !has_mesh {
        return match local_default {
            Some(p) => Err(format!("import path does not exist: {}", p.display())),
            None => Err(format!(
                "adapter '{}' requires an explicit file path",
                spec.adapter_id
            )),
        };
    }

    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    if let Some(local_dir) = local_existing {
        for c in load_local(local_dir, selected)? {
            if selected.is_none_or(|s| s.contains(&c.source_id)) && seen.insert(c.source_id.clone())
            {
                out.push(c);
            }
        }
    }
    if has_mesh {
        for c in proxy_threads::parse_optional_mesh_proxy_db(data_root, spec, selected)? {
            if selected.is_none_or(|s| s.contains(&c.source_id)) && seen.insert(c.source_id.clone())
            {
                out.push(c);
            }
        }
    }
    Ok(out)
}
