use super::supervise::resolve_retryable_input_id_from_outcomes;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Seek, Write};
use std::path::Path;

use serde_json::Value;

use super::ops_control::{HistoryRecord, read_history_event};
use super::{HostError, HostEvent};

pub fn host_stop_message(event: &Value) -> Option<String> {
    if !event["event_id"].is_null() {
        return None;
    }
    let kind = event["type"].as_str()?;
    match kind {
        "host_error" if event["work_stopped"] == true => {}
        "host_process_exit" if event["stopping"] == true || event["code"].as_i64() == Some(0) => {}
        "host_retired" | "host_cancelled" | "host_deadline_expired" => {}
        _ => return None,
    }
    Some(event["error"].as_str().unwrap_or(kind).to_owned())
}

pub fn clears_host_stop(event: &Value) -> bool {
    matches!(
        event["type"].as_str(),
        Some("host_resumed" | "root_readiness" | "input_started")
    )
}

#[derive(Clone, Copy, Default)]
pub struct CleanupReceiptState {
    pub confirmed: Option<bool>,
    cancel_ack: bool,
}

impl CleanupReceiptState {
    pub fn observe(&mut self, event: &Value) {
        match event["type"].as_str() {
            Some("response") if event["command"] == "shutdown" => {
                self.cancel_ack = event["cancel_instance"] == true && event["success"] == true;
                if event["cancel_instance"] == true && !self.cancel_ack {
                    self.confirmed = Some(false);
                }
            }
            Some("host_worker_completed") if event["cleanup_confirmed"] == true => {
                self.confirmed = Some(true);
                self.cancel_ack = false;
            }
            Some("host_cancelled" | "host_deadline_expired") => {
                self.confirmed = event["cleanup_confirmed"].as_bool();
                self.cancel_ack = false;
            }
            Some("host_process_exit") => {
                if self.cancel_ack && event["stopping"] == true && event["code"] == 0 {
                    self.confirmed = Some(true);
                } else if event["code"] != 0 {
                    self.confirmed = None;
                }
                self.cancel_ack = false;
            }
            Some("host_error")
                if event["work_stopped"] == true
                    || event["error"]
                        == "runtime stopped without confirming shell cleanup; work outcome is unknown" =>
            {
                *self = Self::default()
            }
            Some(
                "host_resumed"
                | "accepted"
                | "input_started"
                | "tool_execution_start"
                | "root_readiness"
                | "steering_admitted",
            ) => *self = Self::default(),
            _ => {}
        }
    }
}

pub(crate) struct EventLog {
    pub(super) file: File,
    pub(super) sequence: u64,
    pub(super) bytes: u64,
    pub(super) ownership: super::super::ReplyOwnership,
    pub(super) offsets: BTreeMap<u64, u64>,
    pub(super) input_starts: HashMap<String, u64>,
    pub(super) input_outcomes: HashMap<String, String>,
    pub(super) settled_inputs: HashSet<String>,
    pub(super) completed_dispatches: HashSet<String>,
    pub(super) recent: std::collections::VecDeque<HostEvent>,
    pub(super) deadline_at: Option<u64>,
    pub(super) deadline_configured: bool,
    pub(super) deadline_expired: bool,
    pub(super) stop_reason: Option<String>,
    pub(super) terminal_stop: Option<String>,
    pub(super) has_launched: bool,
    pub(super) receipt: CleanupReceiptState,
    pub(super) work_stopped: bool,
    pub(super) resource_stopped: bool,
    pub(super) work_outcome: Option<String>,
    pub(super) retired: bool,
    pub(super) started: bool,
    pub(super) admitted: bool,
    pub(super) registered: bool,
    pub(super) creator_id: Option<String>,
}

#[cfg(test)]
#[path = "retryable_input_id_tests.rs"]
mod retryable_input_id_tests;

impl EventLog {
    pub(super) fn append(
        &mut self,
        agent_id: &str,
        event: &Value,
        durable: bool,
    ) -> Result<HostEvent, HostError> {
        let record = HostEvent {
            sequence: self.sequence + 1,
            agent_id: agent_id.into(),
            event: event.clone(),
        };
        let bytes = serde_json::to_vec(&record)?;
        self.file.write_all(&bytes)?;
        self.file.write_all(b"\n")?;
        if durable {
            self.file.sync_data()?;
        }
        self.index(&record, self.bytes);
        self.bytes += bytes.len() as u64 + 1;
        self.sequence = record.sequence;
        if self.recent.len() >= 512 {
            self.recent.pop_front();
        }
        self.recent.push_back(record.clone());
        Ok(record)
    }

    pub(super) fn deadline_passed(&self) -> bool {
        self.deadline_at.is_some_and(|at| {
            at <= std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        })
    }

    pub(super) fn resolve_retryable_input_id(
        &self,
        base_input_id: &str,
    ) -> Result<String, HostError> {
        resolve_retryable_input_id_from_outcomes(
            &self.input_starts,
            &self.input_outcomes,
            &self.completed_dispatches,
            base_input_id,
            false,
            |_| Ok(false),
        )
    }

    pub(super) fn resolve_spent_input_id(
        &self,
        base_input_id: &str,
        state_dir: &Path,
    ) -> Result<String, HostError> {
        resolve_retryable_input_id_from_outcomes(
            &self.input_starts,
            &self.input_outcomes,
            &self.completed_dispatches,
            base_input_id,
            true,
            |candidate| {
                Ok(!matches!(
                    super::input_state::harness_input_state(state_dir, candidate)?,
                    super::input_state::SeatInputState::Unseen
                ))
            },
        )
    }

    fn index(&mut self, record: &HostEvent, offset: u64) {
        if (record.sequence - 1).is_multiple_of(128) {
            self.offsets.insert(record.sequence, offset);
        }
        self.ownership.observe(record);
        let event = &record.event;
        let was_confirmed = self.receipt.confirmed == Some(true);
        self.receipt.observe(event);
        if was_confirmed && self.receipt.confirmed != Some(true) {
            self.stop_reason = None;
            self.work_stopped = false;
            self.resource_stopped = false;
            self.work_outcome = None;
        }
        if event["type"] != "host_instance_registered" && event["type"] != "host_retired" {
            self.started = true;
        }
        if event["type"] == "accepted" && event["durable"] == true {
            self.admitted = true;
        }
        if event["type"] == "host_instance_registered" {
            self.registered = true;
            self.creator_id = event["creator_id"].as_str().map(str::to_owned);
        }
        if event["type"] == "host_retired" {
            self.retired = true;
        } else if event["type"] == "host_deadline" {
            self.deadline_configured = true;
            self.deadline_at = event["deadline_at"].as_u64();
        } else if event["type"] == "host_deadline_expired" {
            self.deadline_expired = true;
            self.work_stopped = true;
            self.stop_reason = Some(
                if self.receipt.confirmed == Some(true) {
                    "timed_out"
                } else {
                    "unknown"
                }
                .into(),
            );
        } else if event["type"] == "host_cancelled" {
            self.work_stopped = true;
            if event["resource_stopped"] == true {
                self.resource_stopped = true;
                self.work_outcome = Some("unknown".into());
                if self.creator_id.is_none() {
                    self.creator_id = event["creator_id"].as_str().map(str::to_owned);
                }
            }
            self.stop_reason = Some(
                if self.receipt.confirmed == Some(true) {
                    "cancelled"
                } else {
                    "unknown"
                }
                .into(),
            );
        } else if event["type"] == "host_worker_completed" && event["cleanup_confirmed"] == true {
            self.work_stopped = true;
            self.stop_reason = Some("completed".into());
        } else if event["type"] == "host_error" && event["work_stopped"] == true {
            self.work_stopped = true;
            self.stop_reason = Some("unknown".into());
        } else if event["type"] == "host_process_exit"
            && self.receipt.confirmed == Some(true)
            && self.stop_reason.is_none()
        {
            self.stop_reason = Some("stopped".into());
        } else if event["type"] == "host_resumed" {
            self.stop_reason = None;
            self.work_stopped = false;
            self.resource_stopped = false;
            self.work_outcome = None;
        }
        if matches!(
            event["type"].as_str(),
            Some(
                "host_resumed"
                    | "root_readiness"
                    | "accepted"
                    | "input_started"
                    | "host_process_exit"
            )
        ) || self.stop_reason.is_some()
        {
            self.has_launched = true;
        }
        if clears_host_stop(event) {
            self.terminal_stop = None;
        } else if let Some(msg) = host_stop_message(event) {
            self.terminal_stop = Some(msg);
            self.has_launched = true;
        }
        if event["type"] == "host_dispatch_completed" {
            if let Some(input) = event.get("input_id").and_then(Value::as_str) {
                self.completed_dispatches.insert(input.into());
            }
            return;
        }
        let input = event
            .get("event_id")
            .or_else(|| event.get("input_id"))
            .or_else(|| {
                matches!(event["type"].as_str(), Some("accepted" | "agent_settled"))
                    .then(|| &event["id"])
            });
        if let Some(input) = input.and_then(Value::as_str) {
            self.input_starts
                .entry(input.into())
                .or_insert(record.sequence - 1);
            if event["type"] == "agent_settled"
                && matches!(
                    event.get("status").and_then(Value::as_str),
                    Some("done" | "ok")
                )
            {
                self.settled_inputs.insert(input.into());
            }
            if matches!(
                event["type"].as_str(),
                Some("input_result" | "agent_settled")
            ) && let Some(status) = event.get("status").and_then(Value::as_str)
            {
                self.input_outcomes.insert(input.into(), status.into());
            }
        }
    }
}

pub(super) fn open_log(path: &Path, id: &str) -> Result<EventLog, HostError> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match read_log(options.open(path)?, id, true) {
        Ok(log) => Ok(log),
        Err(HostError::Invalid(ref msg)) if msg == "host event log sequence is corrupt" => {
            repair_log_sequences(path, id)?;
            read_log(options.open(path)?, id, true)
        }
        Err(err) => Err(err),
    }
}

fn repair_log_sequences(path: &Path, id: &str) -> Result<(), HostError> {
    // Repair streams the log for the same reason reads do: one oversized record
    // must not be loaded whole. An omitted record is rewritten as its placeholder.
    let mut reader = BufReader::with_capacity(1 << 20, File::open(path)?);
    let mut repaired = Vec::new();
    let mut seq = 0u64;
    let mut creator_id: Option<String> = None;
    while let Some(record) = read_history_event(&mut reader)? {
        let mut event = match record {
            HistoryRecord::Event(event) => event,
            HistoryRecord::Omitted { event, terminated } if terminated => event,
            HistoryRecord::Omitted { .. } | HistoryRecord::Torn => break,
        };
        if event.agent_id != id {
            continue;
        }
        if event.event["type"] == "host_instance_registered" {
            let line_creator = event.event["creator_id"].as_str().map(str::to_owned);
            if creator_id.is_some() && line_creator != creator_id {
                continue;
            }
            creator_id = line_creator;
        }
        seq += 1;
        event.sequence = seq;
        let mut encoded = serde_json::to_vec(&event)?;
        encoded.push(b'\n');
        repaired.extend_from_slice(&encoded);
    }
    let tmp = path.with_extension("jsonl.repair");
    std::fs::write(&tmp, &repaired)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub(super) fn read_log(
    file: File,
    id: &str,
    repair_incomplete_tail: bool,
) -> Result<EventLog, HostError> {
    let mut reader = BufReader::with_capacity(1 << 20, file.try_clone()?);
    let mut log = EventLog {
        file,
        sequence: 0,
        bytes: 0,
        ownership: Default::default(),
        offsets: BTreeMap::new(),
        input_starts: HashMap::new(),
        input_outcomes: HashMap::new(),
        settled_inputs: HashSet::new(),
        completed_dispatches: HashSet::new(),
        recent: std::collections::VecDeque::with_capacity(512),
        deadline_at: None,
        deadline_configured: false,
        deadline_expired: false,
        stop_reason: None,
        terminal_stop: None,
        has_launched: false,
        receipt: Default::default(),
        work_stopped: false,
        resource_stopped: false,
        work_outcome: None,
        retired: false,
        started: false,
        admitted: false,
        registered: false,
        creator_id: None,
    };
    let mut valid_end = 0;
    // The boot path reads history a record at a time, so a single huge tool
    // output is skipped by its header instead of being loaded into memory.
    while let Some(record) = read_history_event(&mut reader)? {
        let event = match record {
            HistoryRecord::Event(event) => event,
            HistoryRecord::Omitted { event, terminated } => {
                if !terminated {
                    if repair_incomplete_tail {
                        log.file.set_len(valid_end)?;
                    }
                    break;
                }
                event
            }
            HistoryRecord::Torn => {
                if repair_incomplete_tail {
                    log.file.set_len(valid_end)?;
                }
                break;
            }
        };
        if event.sequence != log.sequence + 1 || event.agent_id != id {
            return Err(HostError::Invalid(
                "host event log sequence is corrupt".into(),
            ));
        }
        if event.event["type"] == "host_instance_registered"
            && log.registered
            && event.event["creator_id"].as_str() != log.creator_id.as_deref()
        {
            return Err(HostError::Invalid(
                "recorded instance creator changed".into(),
            ));
        }
        if log.recent.len() >= 512 {
            log.recent.pop_front();
        }
        log.recent.push_back(event.clone());
        log.index(&event, valid_end);
        log.sequence = event.sequence;
        valid_end = reader.stream_position()?;
    }
    log.bytes = valid_end;
    Ok(log)
}

#[cfg(test)]
mod boot_read_tests {
    use super::*;
    use serde_json::json;

    fn record(sequence: u64, event: Value) -> String {
        format!(
            "{}\n",
            serde_json::to_string(&HostEvent {
                sequence,
                agent_id: "proxy".into(),
                event,
            })
            .unwrap()
        )
    }

    /// The real boot read, driven with the shape of row that stopped the fleet:
    /// one tool output far above the cap, surrounded by ordinary events.
    #[test]
    fn the_boot_read_survives_a_giant_tool_output() {
        let dir = std::env::temp_dir().join(format!("boot-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(
                record(
                    1,
                    json!({"type":"host_instance_registered","creator_id":"creator"}),
                )
                .as_bytes(),
            )
            .unwrap();
            let text = "y".repeat(64 * 1024 * 1024);
            file.write_all(record(2, json!({"type":"tool_execution_end","text":text})).as_bytes())
                .unwrap();
            file.write_all(record(3, json!({"type":"input_result","status":"done"})).as_bytes())
                .unwrap();
            file.sync_all().unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size > 64 * 1024 * 1024, "fixture kept the giant row");

        let started = std::time::Instant::now();
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .unwrap();
        let log = read_log(file, "proxy", true).unwrap();
        let elapsed = started.elapsed();

        assert_eq!(log.sequence, 3, "every record kept its place");
        assert_eq!(
            log.bytes, size,
            "byte accounting reached the end of the file"
        );
        let omitted = log
            .recent
            .iter()
            .find(|event| event.sequence == 2)
            .expect("the giant row is still addressable");
        assert_eq!(omitted.event["type"], "host_event_omitted");
        assert!(omitted.event["bytes"].as_u64().unwrap() > 64 * 1024 * 1024);
        assert!(
            omitted.event.get("text").is_none(),
            "the payload stayed on disk"
        );
        assert!(log.recent.iter().any(|event| event.sequence == 3));
        println!("boot read of {size} bytes took {elapsed:?} and kept no payload");
        std::fs::remove_dir_all(&dir).ok();
    }
}
