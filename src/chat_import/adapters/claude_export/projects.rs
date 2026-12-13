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

type Rank = (Option<Duration>, Option<Duration>);
type RankedText<'a> = Option<(Rank, &'a str)>;

#[derive(Default, Clone, Copy)]
struct Donor<'a> {
    uuid: RankedText<'a>,
    filename: RankedText<'a>,
    content: RankedText<'a>,
    created: Option<Duration>,
    updated: Option<Duration>,
}

fn earliest<T: Ord + Copy>(left: Option<T>, right: Option<T>) -> Option<T> {
    left.zip(right).map(|(a, b)| a.min(b)).or(left).or(right)
}

impl<'a> Donor<'a> {
    fn from_document(doc: &'a Document, project_rev: Option<Duration>) -> Self {
        let rank = (doc.created.max(doc.updated), project_rev);
        let membership = (project_rev, rank.0);
        Self {
            uuid: doc.uuid.as_deref().map(|id| (membership, id)),
            filename: doc.filename.as_deref().map(|name| (rank, name)),
            content: doc.content.as_deref().map(|body| (rank, body)),
            created: doc.created,
            updated: doc.updated,
        }
    }

    fn merge(&mut self, other: Self) {
        self.uuid = self.uuid.max(other.uuid);
        self.filename = self.filename.max(other.filename);
        self.content = self.content.max(other.content);
        self.created = earliest(self.created, other.created);
        self.updated = self.updated.max(other.updated);
    }
}

fn next_occurrence<K: Eq + std::hash::Hash>(counts: &mut HashMap<K, usize>, key: K) -> usize {
    let count = counts.entry(key).or_default();
    let index = *count;
    *count += 1;
    index
}

type FileBody<'a> = (Option<&'a str>, &'a str, usize);
type FileOccurrence<'a> = (&'a str, usize);

#[derive(Default)]
struct Occurrences<'a> {
    filenames: HashMap<&'a str, usize>,
    bodies: HashMap<(Option<&'a str>, &'a str), usize>,
}

impl<'a> Occurrences<'a> {
    fn keys(&mut self, doc: &'a Document) -> (Option<FileOccurrence<'a>>, Option<FileBody<'a>>) {
        let name = doc.filename.as_deref();
        let file = name.map(|n| (n, next_occurrence(&mut self.filenames, n)));
        let body = doc
            .content
            .as_deref()
            .map(|b| (name, b, next_occurrence(&mut self.bodies, (name, b))));
        (file, body)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner<'a> {
    Sole(&'a str),
    Conflict,
}

impl<'a> Owner<'a> {
    fn record(slot: &mut Option<Self>, uuid: &'a str) {
        let owner = Self::Sole(uuid);
        let conflict = slot.is_some_and(|previous| previous != owner);
        *slot = Some(if conflict { Self::Conflict } else { owner });
    }
}

#[derive(Default)]
struct Position<'a> {
    latest: RankedText<'a>,
    owner: Option<Owner<'a>>,
    owners: HashMap<Option<Duration>, Option<Owner<'a>>>,
    anonymous: BTreeMap<Option<Duration>, Donor<'a>>,
}

#[derive(Default)]
struct Donors<'a> {
    by_uuid: HashMap<&'a str, Donor<'a>>,
    uuid_by_file_body: HashMap<FileBody<'a>, RankedText<'a>>,
    positions: HashMap<FileOccurrence<'a>, Position<'a>>,
    uuid_in_rev: HashSet<(&'a str, Option<Duration>)>,
    by_anon_file_body: HashMap<FileBody<'a>, Donor<'a>>,
}

impl<'a> Donors<'a> {
    fn collect(&mut self, snapshot: &'a Snapshot) {
        let mut occurrences = Occurrences::default();
        let revision = snapshot.project_rev;
        for doc in snapshot.docs.iter().flatten() {
            let donor = Donor::from_document(doc, revision);
            let (file, body) = occurrences.keys(doc);
            if let Some((_, uuid)) = donor.uuid {
                self.uuid_in_rev.insert((uuid, revision));
                self.by_uuid.entry(uuid).or_default().merge(donor);
                if let Some(key) = file {
                    let position = self.positions.entry(key).or_default();
                    position.latest = position.latest.max(donor.uuid);
                    Owner::record(&mut position.owner, uuid);
                    Owner::record(position.owners.entry(revision).or_default(), uuid);
                }
                if let Some(key) = body {
                    let latest = self.uuid_by_file_body.entry(key).or_default();
                    *latest = (*latest).max(donor.uuid);
                }
            } else {
                if let Some(key) = file {
                    let position = self.positions.entry(key).or_default();
                    position.anonymous.entry(revision).or_default().merge(donor);
                }
                if let Some(key) = body {
                    self.by_anon_file_body.entry(key).or_default().merge(donor);
                }
            }
        }
    }

    fn resolve(
        &self,
        doc: &'a Document,
        occurrences: &mut Occurrences<'a>,
        revision: Option<Duration>,
    ) -> Option<DocumentNote<'a>> {
        let (file, body) = occurrences.keys(doc);
        let position = file.and_then(|key| self.positions.get(&key));
        let identity = match body {
            Some(k) => self.uuid_by_file_body.get(&k).copied().flatten(),
            None => position.and_then(|p| p.latest),
        };
        let compatible = |uuid: Option<&'a str>| {
            let mut known = uuid.map(|id| self.by_uuid[id]).unwrap_or_default();
            if known.content.is_none()
                && let Some(p) = position
            {
                for (&rev, fields) in &p.anonymous {
                    let matches = uuid.is_none_or(|id| {
                        let owner = Some(Owner::Sole(id));
                        match p.owners.get(&rev) {
                            Some(exact) => *exact == owner,
                            None => {
                                (p.owner.is_none() || p.owner == owner)
                                    && !self.uuid_in_rev.contains(&(id, rev))
                            }
                        }
                    });
                    if matches {
                        known.merge(*fields);
                    }
                }
            }
            known
        };
        let id = doc.uuid.as_deref().or_else(|| identity.map(|(_, id)| id));
        let donor = if doc.uuid.is_none()
            && body.is_some()
            && identity.is_none_or(|((rev, _), _)| rev != revision)
            && let Some(Owner::Sole(id)) = position.and_then(|p| *p.owners.get(&revision)?)
            && let fields = compatible(Some(id))
            && fields.content.map(|(_, text)| text) == doc.content.as_deref()
        {
            fields
        } else if id.is_some() || body.is_none() {
            compatible(id)
        } else {
            body.and_then(|k| self.by_anon_file_body.get(&k))
                .copied()
                .unwrap_or_default()
        };
        DocumentNote::from_fields(Donor::from_document(doc, revision), donor)
    }
}

#[derive(Clone, Copy)]
struct DocumentNote<'a> {
    content: (Rank, &'a str),
    filename: (Rank, &'a str),
    key: DocumentKey<'a>,
    created: Option<Duration>,
    updated: Option<Duration>,
}

impl<'a> DocumentNote<'a> {
    fn from_fields(row: Donor<'a>, donor: Donor<'a>) -> Option<Self> {
        let content = row.content.or(donor.content)?;
        let filename = row
            .filename
            .or(donor.filename)
            .unwrap_or(((None, None), "Untitled"));
        let key = match row.uuid.or(donor.uuid) {
            Some((_, id)) => DocumentKey::Uuid(id),
            None => DocumentKey::Content(filename.1, content.1),
        };
        Some(Self {
            content,
            filename,
            key,
            created: earliest(row.created, donor.created),
            updated: row.updated.max(donor.updated),
        })
    }

    fn emit(self, source: &mut SourceTurns) {
        let text = format!(
            "Project knowledge: {}\n\n{}",
            self.filename.1, self.content.1
        );
        source.push("note".into(), text, self.created, self.updated);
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
        let scalar = |key| Some(project.get(key)?.as_str()?.trim().to_owned());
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

fn append_documents(snapshots: &[Snapshot], source: &mut SourceTurns) {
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
    if snapshots.len() == 1 {
        for doc in first {
            let row = Donor::from_document(doc, revision);
            if let Some(note) = DocumentNote::from_fields(row, Donor::default()) {
                note.emit(source);
            }
        }
        return;
    }
    let mut donors = Donors::default();
    for snapshot in snapshots {
        donors.collect(snapshot);
    }
    let mut lists = lists.peekable();
    let single_list = lists.peek().is_none();
    let mut positions = HashMap::new();
    let mut documents: Vec<DocumentNote> = Vec::new();
    for list in std::iter::once(first).chain(lists) {
        let mut occurrences = HashMap::new();
        let mut input_occurrences = Occurrences::default();
        for row in list {
            let Some(doc) = donors.resolve(row, &mut input_occurrences, revision) else {
                continue;
            };
            if single_list {
                doc.emit(source);
                continue;
            }
            let occurrence = next_occurrence(&mut occurrences, doc.key);
            let index = *positions
                .entry((doc.key, occurrence))
                .or_insert(documents.len());
            if let Some(previous) = documents.get_mut(index) {
                if (doc.content, doc.filename) > (previous.content, previous.filename) {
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
    let fallback = snapshots.iter().map(|s| s.fallback).max()?;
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
        ("Project description", field(|s| s.description.as_deref())),
        ("Project instructions", field(|s| s.instructions.as_deref())),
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
