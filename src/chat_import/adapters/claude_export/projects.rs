use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use serde_json::Value;

use super::{
    CLAUDE_EXPORT_ADAPTER_ID, ImportedConversation, SourceTurns, parse_timestamp, stable_hash_hex,
};

#[derive(Default)]
pub(super) struct Projects {
    identified: BTreeMap<String, Vec<Snapshot>>,
    starters: HashSet<String>,
    anonymous: Vec<Snapshot>,
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Snapshot {
    project_rev: Option<Duration>,
    docs: Option<Vec<Document>>,
    instructions: Option<String>,
    description: Option<String>,
    name: Option<String>,
    created: Option<Duration>,
    updated: Option<Duration>,
    fallback: Duration,
    qualifies: bool,
    docs_cleared: bool,
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Document {
    uuid: Option<String>,
    filename: Option<String>,
    content: Option<String>,
    created: Option<Duration>,
    updated: Option<Duration>,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum DocumentKey<'a> {
    Uuid(&'a str),
    Content(&'a str, &'a str),
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum DocumentIdentity<'a> {
    Uuid(&'a str),
    Filename(&'a str),
}

#[derive(Clone, Copy)]
struct DocumentNote<'a> {
    key: DocumentKey<'a>,
    filename: &'a str,
    content: &'a str,
    created: Option<Duration>,
    updated: Option<Duration>,
}

impl DocumentNote<'_> {
    fn emit(self, source: &mut SourceTurns) {
        source.push(
            "note".into(),
            format!("Project knowledge: {}\n\n{}", self.filename, self.content),
            self.created,
            self.updated,
        );
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

impl Projects {
    pub(super) fn collect(&mut self, project: &Value, project_entry: bool, fallback: Duration) {
        let uuid = text(project, "uuid");
        if project.get("is_starter_project").and_then(Value::as_bool) == Some(true) {
            if let Some(uuid) = uuid {
                self.starters.insert(uuid.to_owned());
            }
            return;
        }
        let scalar = |key| {
            project
                .get(key)
                .and_then(Value::as_str)
                .map(|s| s.trim().to_owned())
        };
        let instructions = scalar("prompt_template");
        let description = scalar("description");
        let docs = project.get("docs").and_then(Value::as_array);
        let marked = project_entry
            || project.get("is_private").is_some()
            || project.get("is_starter_project").is_some();
        let name = scalar("name");
        let qualifies = docs.is_some() || instructions.is_some() || (marked && uuid.is_some());
        if !qualifies && (uuid.is_none() || (description.is_none() && name.is_none())) {
            return;
        }
        let docs_cleared = docs.is_some_and(Vec::is_empty);
        let created = parse_timestamp(project.get("created_at"));
        let updated = parse_timestamp(project.get("updated_at"));
        let docs = docs.map(|items| {
            items
                .iter()
                .filter_map(|doc| {
                    let uuid = text(doc, "uuid").map(str::to_owned);
                    let filename = ["file_name", "filename", "name"]
                        .into_iter()
                        .find_map(|key| text(doc, key))
                        .map(str::to_owned);
                    let content = text(doc, "content").map(str::to_owned);
                    if uuid.is_none() && filename.is_none() && content.is_none() {
                        return None;
                    }
                    Some(Document {
                        uuid,
                        filename,
                        content,
                        created: parse_timestamp(doc.get("created_at")),
                        updated: parse_timestamp(doc.get("updated_at")),
                    })
                })
                .collect()
        });
        let snapshot = Snapshot {
            project_rev: created.max(updated),
            fallback,
            docs,
            instructions,
            description,
            name,
            qualifies,
            docs_cleared,
            created,
            updated,
        };
        if let Some(uuid) = uuid {
            self.identified
                .entry(uuid.to_owned())
                .or_default()
                .push(snapshot);
        } else {
            self.anonymous.push(snapshot);
        }
    }

    pub(super) fn conversations(self) -> impl Iterator<Item = ImportedConversation> {
        let starters = self.starters;
        self.identified
            .into_iter()
            .filter(move |(uuid, _)| !starters.contains(uuid))
            .filter_map(|(uuid, snapshots)| conversation(Some(uuid), snapshots))
            .chain(
                self.anonymous
                    .into_iter()
                    .filter_map(|snapshot| conversation(None, vec![snapshot])),
            )
    }
}

// An empty field clears content only when both snapshots can be dated.
fn field_revision(
    fields: impl Iterator<Item = (Option<Duration>, bool)>,
) -> Option<Option<Duration>> {
    let mut latest_content = None;
    let mut latest_clear = None;
    for (revision, empty) in fields {
        if empty {
            latest_clear = latest_clear.max(revision);
        } else {
            latest_content = latest_content.max(Some(revision));
        }
    }
    latest_content.filter(|revision| revision.is_none() || latest_clear <= *revision)
}

fn append_documents<'a>(snapshots: &'a [Snapshot], source: &mut SourceTurns) {
    let Some(revision) = field_revision(
        snapshots
            .iter()
            .filter_map(|s| s.docs.as_ref().map(|_| (s.project_rev, s.docs_cleared))),
    ) else {
        return;
    };
    let mut lists = snapshots
        .iter()
        .filter(|s| s.project_rev == revision)
        .filter_map(|s| s.docs.as_deref())
        .filter(|docs| !docs.is_empty());
    let Some(first) = lists.next() else { return };
    let mut donors = HashMap::new();
    if snapshots.len() > 1 {
        let mut record = |id: DocumentIdentity<'a>, rank, doc: &'a Document| {
            let best = donors.entry(id).or_insert((rank, doc));
            if rank > best.0 {
                *best = (rank, doc);
            }
        };
        for snapshot in snapshots {
            for doc in snapshot.docs.iter().flatten() {
                if doc.content.is_some() {
                    let rank = (doc.created.max(doc.updated), snapshot.project_rev);
                    if let Some(uuid) = doc.uuid.as_deref() {
                        record(DocumentIdentity::Uuid(uuid), rank, doc);
                    }
                    if let Some(filename) = doc.filename.as_deref() {
                        record(DocumentIdentity::Filename(filename), rank, doc);
                    }
                }
            }
        }
    }
    let note = |doc: &'a Document| {
        let donor = doc
            .uuid
            .as_deref()
            .and_then(|uuid| donors.get(&DocumentIdentity::Uuid(uuid)))
            .or_else(|| {
                doc.filename
                    .as_deref()
                    .and_then(|name| donors.get(&DocumentIdentity::Filename(name)))
                    .filter(|(_, candidate)| doc.uuid.is_none() || candidate.uuid.is_none())
            })
            .map_or(doc, |(_, d)| *d);
        let content = doc.content.as_deref().or(donor.content.as_deref())?;
        let filename = doc
            .filename
            .as_deref()
            .or(donor.filename.as_deref())
            .unwrap_or("Untitled");
        let key = doc
            .uuid
            .as_deref()
            .or(donor.uuid.as_deref())
            .map_or(DocumentKey::Content(filename, content), DocumentKey::Uuid);
        Some(DocumentNote {
            key,
            filename,
            content,
            created: doc.created.or(donor.created),
            updated: doc.updated.or(donor.updated),
        })
    };
    let mut lists = lists.peekable();
    if lists.peek().is_none() {
        first
            .iter()
            .filter_map(note)
            .for_each(|doc| doc.emit(source));
        return;
    }
    let mut positions = HashMap::new();
    let mut documents: Vec<DocumentNote> = Vec::new();
    for list in std::iter::once(first).chain(lists) {
        let mut occurrences = HashMap::new();
        for doc in list.iter().filter_map(note) {
            let occurrence = occurrences.entry(doc.key).or_insert(0usize);
            let index = *positions
                .entry((doc.key, *occurrence))
                .or_insert(documents.len());
            *occurrence += 1;
            if let Some(previous) = documents.get_mut(index) {
                if doc.created.max(doc.updated) > previous.created.max(previous.updated) {
                    *previous = doc;
                }
            } else {
                documents.push(doc);
            }
        }
    }
    for doc in documents {
        doc.emit(source);
    }
}

fn conversation(
    uuid: Option<String>,
    mut snapshots: Vec<Snapshot>,
) -> Option<ImportedConversation> {
    if !snapshots.iter().any(|s| s.qualifies) {
        return None;
    }
    snapshots.sort_unstable_by(|left, right| right.cmp(left));
    let fallback = snapshots
        .iter()
        .map(|s| s.fallback)
        .max()
        .unwrap_or_default();
    let created = snapshots.iter().filter_map(|s| s.created).min();
    let updated = snapshots.iter().filter_map(|s| s.updated).max();
    let mut source = SourceTurns::default();
    let field = |get: fn(&Snapshot) -> Option<&str>| {
        let revision = field_revision(
            snapshots
                .iter()
                .filter_map(|s| Some((s.project_rev, get(s)?.is_empty()))),
        )?;
        snapshots
            .iter()
            .filter(|s| s.project_rev == revision)
            .filter_map(get)
            .max()
    };
    let name = field(|s| s.name.as_deref()).filter(|s| !s.is_empty());
    for (label, body) in [
        (
            "Project description",
            field(|snapshot| snapshot.description.as_deref()),
        ),
        (
            "Project instructions",
            field(|snapshot| snapshot.instructions.as_deref()),
        ),
    ] {
        if let Some(body) = body.filter(|body| !body.is_empty()) {
            source.push("user".into(), format!("{label}\n\n{body}"), None, None);
        }
    }
    append_documents(&snapshots, &mut source);
    let (dates, turns) = source.resolve(created, updated, fallback);
    let first = turns.first()?;
    let id = uuid.unwrap_or_else(|| {
        stable_hash_hex(&format!(
            "{}:{}:{}",
            created.unwrap_or_default().as_secs(),
            name.unwrap_or_default(),
            first.content
        ))
    });
    Some(ImportedConversation::from_dated_turns(
        format!("claude_export:project:{id}"),
        CLAUDE_EXPORT_ADAPTER_ID,
        Some(name.unwrap_or("Claude Project")),
        "Claude Project",
        "owner".to_string(),
        dates,
        vec!["owner".to_string()],
        turns,
    ))
}
