//! Recognition anchors (`source_id` base, `creation_nanos`, `unique_title_id`) hash only immutable creation metadata; `fingerprint` and `variant_id` digest content for replay.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::{ImportedConversation, ImportedTurn};
use crate::chat_import::SourceTurnDates;

type FamilyKey = (String, Option<Duration>);
pub(super) type Record = (ImportedConversation, Option<FamilyKey>);

fn dates(item: &ImportedConversation) -> &[SourceTurnDates] {
    &item.import_snapshot.as_ref().unwrap().turn_dates
}

fn variant_id((item, origin): &Record) -> Option<String> {
    let (name, start) = origin.as_ref()?;
    Some(dated_id(*start, Some(name), &item.turns, dates(item)))
}

fn turn_identity(item: &ImportedConversation, index: usize) -> (&str, SourceTurnDates, &str) {
    let turn = &item.turns[index];
    (&turn.role, dates(item)[index], &turn.content)
}

fn revision(item: &ImportedConversation) -> (u64, u32, usize) {
    (
        item.updated_at,
        item.updated_at_subsec_nanos,
        item.message_count,
    )
}

pub(super) fn dedupe_conversations(items: Vec<Record>) -> Vec<ImportedConversation> {
    let mut families = BTreeMap::<_, Vec<_>>::new();
    for record in items {
        families
            .entry(record.0.source_id.clone())
            .or_default()
            .push(record);
    }
    let mut out = Vec::new();
    for mut family in families.into_values() {
        if family.len() == 1 {
            out.push(family.pop().unwrap().0);
            continue;
        }
        let mut distinct = BTreeMap::new();
        family.sort_by_key(|(item, _)| Reverse(revision(item)));
        for record in family {
            distinct.entry(variant_id(&record)).or_insert(record);
        }
        let mut rows: Vec<_> = distinct.into_values().collect();
        rows.sort_by_key(|(item, _)| Reverse(item.message_count));
        let mut kept: Vec<Record> = Vec::new();
        for (item, key) in rows {
            let extensions = kept
                .iter()
                .take_while(|(next, _)| next.message_count > item.message_count)
                .filter(|(next, other)| {
                    let (Some((name, start)), Some((other_name, other_start))) = (&key, other)
                    else {
                        return false;
                    };
                    name == other_name
                        && (start == other_start
                            || (start.is_none()
                                && next
                                    .import_snapshot
                                    .as_ref()
                                    .unwrap()
                                    .creation_nanos
                                    .is_none()))
                        && revision(&item) <= revision(next)
                        && (0..item.turns.len())
                            .all(|index| turn_identity(&item, index) == turn_identity(next, index))
                });
            if extensions.take(2).count() != 1 {
                kept.push((item, key));
            }
        }
        if kept.len() > 1 {
            distinguish(&mut kept);
        }
        out.extend(kept.into_iter().map(|(item, _)| item));
    }
    out
}

pub(super) fn anonymous_id(
    start: Option<Duration>,
    name: Option<&str>,
    turns: &[ImportedTurn],
) -> String {
    dated_id(start, name, turns, &[])
}

fn dated_id(
    start: Option<Duration>,
    name: Option<&str>,
    turns: &[ImportedTurn],
    dates: &[SourceTurnDates],
) -> String {
    let mut digest = Sha256::new();
    let mut field = |bytes: &[u8]| {
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    };
    let nanos = start.map_or(u128::MAX, |date| date.as_nanos());
    field(&nanos.to_le_bytes());
    if let Some(name) = name {
        field(b"name");
        field(name.as_bytes());
    }
    for (index, turn) in turns.iter().enumerate() {
        field(turn.role.as_bytes());
        if let Some(Some(range)) = dates.get(index) {
            for (seconds, nanos) in range {
                field(&seconds.to_le_bytes());
                field(&nanos.to_le_bytes());
            }
        } else {
            field(&start.map_or(0, |_| turn.timestamp).to_le_bytes());
        }
        field(turn.content.as_bytes());
    }
    format!("{:x}", digest.finalize())[..24].to_owned()
}

fn mark_sibling_prefixes(kept: &mut [Record]) {
    let mut pending = vec![(0, 0, (0..kept.len()).collect::<Vec<_>>())];
    while let Some((depth, floor, members)) = pending.pop() {
        let mut branches = BTreeMap::<_, Vec<_>>::new();
        let mut ended = Vec::new();
        for &index in &members {
            if members.len() > 1 && kept[index].0.turns.len() > depth {
                branches
                    .entry(turn_identity(&kept[index].0, depth))
                    .or_default()
                    .push(index);
            } else {
                ended.push(index);
            }
        }
        let child_floor = if ended.is_empty() { floor } else { depth };
        pending.extend(
            branches
                .into_values()
                .map(|group| (depth + 1, child_floor, group)),
        );
        for index in ended {
            let (item, origin) = &mut kept[index];
            if let (Some(snapshot), Some((name, _))) = (&mut item.import_snapshot, origin) {
                snapshot.same_title_prefix_turns =
                    (!name.is_empty() && *name == item.title).then_some(floor + 1);
                snapshot.unique_prefix_turns = (members.len() == 1).then_some(depth);
            }
        }
    }
}

fn distinguish(kept: &mut [Record]) {
    mark_sibling_prefixes(kept);
    let mut origins = BTreeMap::<_, Vec<_>>::new();
    let mut titles = BTreeMap::<_, Vec<_>>::new();
    for (index, (item, key)) in kept.iter().enumerate() {
        if let Some((_, start)) = key {
            origins.entry(*start).or_default().push(index);
            if let Some(key) = &item.import_snapshot.as_ref().unwrap().unique_title_id {
                titles.entry(key.clone()).or_default().push(index);
            }
        }
    }
    for repeats in titles.into_values().filter(|rows| rows.len() > 1) {
        for index in repeats {
            kept[index]
                .0
                .import_snapshot
                .as_mut()
                .unwrap()
                .unique_title_id = None;
        }
    }
    for (start, members) in origins {
        let mut groups = vec![(0, members)];
        while let Some((depth, members)) = groups.pop() {
            if members.len() == 1 {
                let item = &mut kept[members[0]].0;
                let suffix = dated_id(start, None, &item.turns[..depth], dates(item));
                item.source_id.push_str(&format!(":{suffix}"));
                continue;
            }
            let mut next = BTreeMap::<_, Vec<_>>::new();
            let mut ended = Vec::new();
            for index in members {
                if kept[index].0.turns.len() > depth {
                    let key = turn_identity(&kept[index].0, depth);
                    next.entry(key).or_default().push(index);
                } else {
                    ended.push(index);
                }
            }
            groups.extend(next.into_values().map(|group| (depth + 1, group)));
            for index in ended {
                let record = &mut kept[index];
                let suffix = record
                    .0
                    .import_snapshot
                    .as_ref()
                    .unwrap()
                    .unique_title_id
                    .clone()
                    .unwrap_or_else(|| variant_id(record).unwrap());
                record.0.source_id.push_str(&format!(":{suffix}"));
            }
        }
    }
}
