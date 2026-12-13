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
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Document {
    uuid: Option<String>,
    filename: String,
    content: String,
    created: Option<Duration>,
    updated: Option<Duration>,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum DocumentKey<'a> {
    Uuid(&'a str),
    Content(&'a str, &'a str),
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
        if docs.is_none()
            && instructions.is_none()
            && !(marked && uuid.is_some() && description.is_some())
        {
            return;
        }
        let created = parse_timestamp(project.get("created_at"));
        let updated = parse_timestamp(project.get("updated_at"));
        let docs = docs.map(|items| {
            items
                .iter()
                .filter_map(|doc| {
                    let content = text(doc, "content")?.to_owned();
                    let created = parse_timestamp(doc.get("created_at"));
                    let updated = parse_timestamp(doc.get("updated_at"));
                    Some(Document {
                        uuid: text(doc, "uuid").map(str::to_owned),
                        filename: ["file_name", "filename", "name"]
                            .into_iter()
                            .find_map(|key| text(doc, key))
                            .unwrap_or("Untitled")
                            .to_owned(),
                        content,
                        created,
                        updated,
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
            name: text(project, "name").map(str::to_owned),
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

fn conversation(
    uuid: Option<String>,
    mut snapshots: Vec<Snapshot>,
) -> Option<ImportedConversation> {
    snapshots.sort_unstable_by(|left, right| right.cmp(left));
    let fallback = snapshots
        .iter()
        .map(|s| s.fallback)
        .max()
        .unwrap_or_default();
    let name = snapshots.iter().find_map(|s| s.name.as_deref());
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
    let revision = field_revision(
        snapshots
            .iter()
            .filter_map(|s| Some((s.project_rev, s.docs.as_ref()?.is_empty()))),
    );
    let mut others = snapshots
        .iter()
        .filter(|s| Some(s.project_rev) == revision)
        .filter_map(|s| s.docs.as_ref())
        .filter(|docs| !docs.is_empty())
        .peekable();
    if let Some(first) = others.next() {
        let mut emit = |doc: &Document| {
            source.push(
                "note".into(),
                format!("Project knowledge: {}\n\n{}", doc.filename, doc.content),
                doc.created,
                doc.updated,
            )
        };
        if others.peek().is_none() {
            first.iter().for_each(emit);
        } else {
            let mut positions = HashMap::new();
            let mut documents: Vec<&Document> = Vec::new();
            for docs in std::iter::once(first).chain(others) {
                let mut occurrences = HashMap::new();
                for doc in docs {
                    let key = match doc.uuid.as_deref() {
                        Some(uuid) => DocumentKey::Uuid(uuid),
                        None => DocumentKey::Content(&doc.filename, &doc.content),
                    };
                    let occurrence = occurrences.entry(key).or_insert(0usize);
                    let index = *positions
                        .entry((key, *occurrence))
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
                emit(doc);
            }
        }
    }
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
