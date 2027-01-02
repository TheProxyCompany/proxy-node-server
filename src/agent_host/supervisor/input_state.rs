use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;

use super::HostError;

const LOG_HEAD_PROBE_BYTES: usize = 64;
const MAX_STEERING_CHAIN_HOPS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatInputOutcome {
    Done,
    Error,
    AuthorityRefused,
    Interrupted,
}

#[derive(Clone, Debug)]
pub enum SeatInputState {
    Unseen,
    Unsettled,
    Settled {
        outcome: SeatInputOutcome,
        steered: bool,
        input: Option<Value>,
    },
}

#[derive(Clone, Debug, Default)]
struct InputRecord {
    committed_log_offset: Option<u64>,
    aborted: bool,
    outcome: Option<SeatInputOutcome>,
    steering_admitted: bool,
    merged_into: Option<String>,
}

#[derive(Default)]
struct InboxSnapshot {
    admitted: HashSet<String>,
    committed: HashMap<String, Value>,
    aborted: HashSet<String>,
}

#[derive(Default)]
struct DirIndex {
    log_bytes: u64,
    strict_log_bytes: u64,
    log_head: Vec<u8>,
    inputs: HashMap<String, InputRecord>,
    refused_dispatches: HashSet<String>,
}

fn may_affect_log_input_state(line: &str) -> bool {
    line.contains("\"kind\"")
        && (line.contains("\"input\"")
            || line.contains("\"input_done\"")
            || line.contains("\"abort\"")
            || line.contains("\"steering_admitted\"")
            || line.contains("\"habit_launched\"")
            || line.contains("\"child_input_forwarded\""))
}

fn read_inbox_snapshot(state_dir: &Path, strict: bool) -> Result<InboxSnapshot, HostError> {
    let file = match File::open(state_dir.join("inbox.jsonl")) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound && !strict => {
            return Ok(InboxSnapshot::default());
        }
        Err(err) => return Err(err.into()),
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut snapshot = InboxSnapshot::default();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        if !line.ends_with('\n') {
            if strict {
                return Err(HostError::AcceptanceUnknown);
            }
            break;
        }
        let record: Value = match serde_json::from_str(line.trim()) {
            Ok(record) => record,
            Err(err) if strict => return Err(err.into()),
            Err(_) => continue,
        };
        if record["kind"] == "abort" {
            if let Some(id) = record["id"].as_str() {
                snapshot.aborted.insert(id.to_owned());
            }
        } else if record["kind"] == "input" {
            if let Some(id) = record["input"]["id"].as_str() {
                snapshot.admitted.insert(id.to_owned());
                snapshot
                    .committed
                    .insert(id.to_owned(), record["input"].clone());
            }
        } else if matches!(record["type"].as_str(), Some("prompt" | "event"))
            && let Some(id) = record["id"].as_str().map(str::to_owned)
        {
            snapshot.committed.insert(id, record);
        }
    }
    Ok(snapshot)
}

fn read_committed_input_at_offset(state_dir: &Path, offset: u64) -> Option<Value> {
    let mut file = File::open(state_dir.join("log.jsonl")).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 || !line.ends_with('\n') {
        return None;
    }
    let record: Value = serde_json::from_str(line.trim()).ok()?;
    if record["kind"] == "input" {
        Some(record["input"].clone())
    } else {
        None
    }
}

impl DirIndex {
    fn reset(&mut self) {
        self.log_bytes = 0;
        self.strict_log_bytes = 0;
        self.log_head.clear();
        self.inputs.clear();
        self.refused_dispatches.clear();
    }

    fn apply_log_record(&mut self, record: &Value, line_offset: u64) {
        match record["kind"].as_str() {
            Some("input") => {
                if let Some(id) = record["input"]["id"].as_str() {
                    self.inputs
                        .entry(id.to_owned())
                        .or_default()
                        .committed_log_offset = Some(line_offset);
                }
            }
            Some("abort") => {
                if let Some(id) = record["id"].as_str() {
                    self.inputs.entry(id.to_owned()).or_default().aborted = true;
                }
            }
            Some("input_done") => {
                if let Some(id) = record["id"].as_str() {
                    let outcome = match record["status"].as_str() {
                        Some("error") if record["error_code"] == "authority_changed" => {
                            self.refused_dispatches.insert(dispatch_base(id).to_owned());
                            SeatInputOutcome::AuthorityRefused
                        }
                        Some("error") => SeatInputOutcome::Error,
                        Some("interrupted" | "aborted") => SeatInputOutcome::Interrupted,
                        _ => SeatInputOutcome::Done,
                    };
                    self.inputs.entry(id.to_owned()).or_default().outcome = Some(outcome);
                }
            }
            Some("habit_launched" | "child_input_forwarded") => {
                if let Some(id) = record["id"].as_str() {
                    self.inputs.entry(id.to_owned()).or_default().outcome =
                        Some(SeatInputOutcome::Done);
                }
            }
            Some("steering_admitted") => {
                if let Some(id) = record["id"].as_str() {
                    let entry = self.inputs.entry(id.to_owned()).or_default();
                    entry.steering_admitted = true;
                    if let Some(target) = record["merged_into"].as_str() {
                        entry.merged_into = Some(target.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    fn refresh_log(&mut self, state_dir: &Path, strict: bool) -> Result<(), HostError> {
        let mut file = match File::open(state_dir.join("log.jsonl")) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound && !strict => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let len = file.metadata()?.len();
        let probe_len = (len as usize).min(LOG_HEAD_PROBE_BYTES);
        let mut head = vec![0u8; probe_len];
        if probe_len > 0 {
            file.read_exact(&mut head)?;
        }
        let compacted = len < self.log_bytes
            || len < self.strict_log_bytes
            || (!self.log_head.is_empty() && !head.starts_with(&self.log_head));
        if compacted {
            self.reset();
        }
        if self.log_head.len() < LOG_HEAD_PROBE_BYTES && head.len() > self.log_head.len() {
            self.log_head = head;
        }

        let start_offset = if strict {
            self.strict_log_bytes
        } else {
            self.log_bytes
        };
        if len == start_offset {
            return Ok(());
        }

        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(start_offset))?;
        let mut offset = start_offset;
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line)?;
            if read == 0 {
                break;
            }
            if !line.ends_with('\n') {
                if strict {
                    return Err(HostError::AcceptanceUnknown);
                }
                break;
            }
            let line_offset = offset;
            offset += read as u64;
            if !strict && !may_affect_log_input_state(&line) {
                self.log_bytes = offset;
                continue;
            }
            let record: Value = match serde_json::from_str(line.trim()) {
                Ok(record) => record,
                Err(err) if strict => return Err(err.into()),
                Err(_) => {
                    self.log_bytes = offset;
                    continue;
                }
            };
            self.apply_log_record(&record, line_offset);
            if strict {
                self.strict_log_bytes = offset;
                if offset > self.log_bytes {
                    self.log_bytes = offset;
                }
            } else {
                self.log_bytes = offset;
            }
        }
        Ok(())
    }

    fn resolve_state(
        &self,
        state_dir: &Path,
        inbox: &InboxSnapshot,
        input_id: &str,
    ) -> SeatInputState {
        let mut current = input_id;
        let mut steered = false;
        let mut visited = HashSet::new();

        for _ in 0..=MAX_STEERING_CHAIN_HOPS {
            if self.refused_dispatches.contains(dispatch_base(current)) {
                return SeatInputState::Settled {
                    outcome: SeatInputOutcome::AuthorityRefused,
                    steered: false,
                    input: None,
                };
            }
            if !visited.insert(current) {
                return SeatInputState::Settled {
                    outcome: SeatInputOutcome::Interrupted,
                    steered: false,
                    input: None,
                };
            }
            let rec = self.inputs.get(current);
            let aborted = inbox.aborted.contains(current) || rec.is_some_and(|r| r.aborted);
            if aborted {
                return SeatInputState::Settled {
                    outcome: SeatInputOutcome::Interrupted,
                    steered: false,
                    input: None,
                };
            }
            if let Some(outcome) = rec.and_then(|r| r.outcome) {
                if steered {
                    return SeatInputState::Settled {
                        outcome,
                        steered: outcome == SeatInputOutcome::Done,
                        input: None,
                    };
                }
                let input = if outcome == SeatInputOutcome::Done {
                    rec.and_then(|r| r.committed_log_offset)
                        .and_then(|off| read_committed_input_at_offset(state_dir, off))
                        .or_else(|| inbox.committed.get(current).cloned())
                } else {
                    None
                };
                return SeatInputState::Settled {
                    outcome,
                    steered: false,
                    input,
                };
            }
            if let Some(rec) = rec.filter(|r| r.steering_admitted) {
                if let Some(target) = rec.merged_into.as_deref() {
                    steered = true;
                    current = target;
                    continue;
                }
                return SeatInputState::Settled {
                    outcome: SeatInputOutcome::Done,
                    steered: true,
                    input: None,
                };
            }
            let committed = inbox.committed.contains_key(current)
                || rec.is_some_and(|r| r.committed_log_offset.is_some());
            if committed {
                return SeatInputState::Unsettled;
            }
            return if steered {
                SeatInputState::Settled {
                    outcome: SeatInputOutcome::Done,
                    steered: true,
                    input: None,
                }
            } else {
                SeatInputState::Unseen
            };
        }

        SeatInputState::Settled {
            outcome: SeatInputOutcome::Interrupted,
            steered: false,
            input: None,
        }
    }
}

fn dispatch_base(input_id: &str) -> &str {
    let id = input_id.strip_suffix(":overflow-retry").unwrap_or(input_id);
    match id.rsplit_once(":retry-") {
        Some((base, attempt))
            if !attempt.is_empty() && attempt.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => id,
    }
}

pub(crate) fn check_dispatch_authority(state_dir: &Path, base: &str) -> Result<(), HostError> {
    let entry = dir_index(state_dir);
    let mut index = entry.lock().unwrap_or_else(|e| e.into_inner());
    index.refresh_log(state_dir, false)?;
    if index.refused_dispatches.contains(base) {
        return Err(HostError::AuthorityRefused);
    }
    Ok(())
}

fn dir_index(state_dir: &Path) -> Arc<Mutex<DirIndex>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<DirIndex>>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(state_dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(DirIndex::default()))),
    )
}

pub(super) fn has_unsettled_input(state_dir: &Path) -> Result<bool, HostError> {
    let inbox = read_inbox_snapshot(state_dir, false)?;
    let entry = dir_index(state_dir);
    let mut index = entry.lock().unwrap_or_else(|e| e.into_inner());
    index.refresh_log(state_dir, false)?;
    Ok(inbox.committed.keys().chain(index.inputs.keys()).any(|id| {
        !inbox.aborted.contains(id)
            && !index
                .inputs
                .get(id)
                .is_some_and(|r| r.aborted || r.outcome.is_some() || r.steering_admitted)
    }))
}

pub fn harness_input_state(state_dir: &Path, input_id: &str) -> Result<SeatInputState, HostError> {
    let inbox = read_inbox_snapshot(state_dir, false)?;
    let entry = dir_index(state_dir);
    let mut index = entry.lock().unwrap_or_else(|e| e.into_inner());
    index.refresh_log(state_dir, false)?;
    Ok(index.resolve_state(state_dir, &inbox, input_id))
}

pub(super) fn reconcile_harness_worker_inputs(
    state_dir: &Path,
    pending: &HashSet<String>,
) -> Result<HashSet<String>, HostError> {
    let inbox = read_inbox_snapshot(state_dir, true)?;
    let admitted: HashSet<String> = pending
        .iter()
        .filter(|id| inbox.admitted.contains(id.as_str()))
        .cloned()
        .collect();
    if admitted.is_empty() {
        return Ok(HashSet::new());
    }
    let entry = dir_index(state_dir);
    let mut index = entry.lock().unwrap_or_else(|e| e.into_inner());
    index.refresh_log(state_dir, true)?;
    let settled: HashSet<String> = admitted
        .iter()
        .filter(|id| {
            matches!(
                index.resolve_state(state_dir, &inbox, id),
                SeatInputState::Settled { .. }
            )
        })
        .cloned()
        .collect();
    if admitted != settled {
        return Err(HostError::Invalid(
            "finite worker still has an admitted input without a settlement receipt".into(),
        ));
    }
    Ok(settled)
}
