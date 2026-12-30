use super::*;
use std::io::BufRead;
use std::io::BufReader;
use std::time::Duration;

impl AgentHost {
    pub fn instance_generation(&self, id: &str) -> Option<u64> {
        self.agent(id)
            .ok()
            .map(|agent| agent.generation.load(Ordering::SeqCst))
    }

    pub async fn confirm_instance_stopped(&self, id: &str) -> Option<u64> {
        let agent = self.agent(id).ok()?;
        let gen_before = agent.generation.load(Ordering::SeqCst);
        self.cancel_instance(id).await.ok()?;
        Some(gen_before.max(agent.generation.load(Ordering::SeqCst)))
    }

    pub async fn cancel_party_tasks(&self, should_cancel: impl Fn(&InstanceDescriptor) -> bool) {
        let _ = self.cancel_party_tasks_inner(should_cancel, true).await;
    }

    /// Force-cancel every registered task instance matching `should_cancel`,
    /// including actively running turns (`has_pending_work() == true`).
    /// Returns `true` iff every matched instance confirmed cancellation.
    pub async fn cancel_party_tasks_forced(
        &self,
        should_cancel: impl Fn(&InstanceDescriptor) -> bool,
    ) -> bool {
        self.cancel_party_tasks_forced_report(should_cancel)
            .await
            .unconfirmed
            .is_empty()
    }

    /// Force-cancel every registered task instance matching `should_cancel` and
    /// return exact per-instance `(instance_id -> generation)` receipts.
    pub async fn cancel_party_tasks_forced_report(
        &self,
        should_cancel: impl Fn(&InstanceDescriptor) -> bool,
    ) -> ForcedCancelReport {
        self.cancel_party_tasks_inner(should_cancel, false).await
    }

    async fn cancel_party_tasks_inner(
        &self,
        should_cancel: impl Fn(&InstanceDescriptor) -> bool,
        skip_pending: bool,
    ) -> ForcedCancelReport {
        let mut report = ForcedCancelReport::default();
        for id in self.registered_agents() {
            let Ok(desc) = self.descriptor(&id) else {
                continue;
            };
            if desc.creator_id.is_none() || (skip_pending && desc.task_id.is_none()) {
                continue;
            }
            let Ok(agent) = self.agent(&id) else {
                continue;
            };
            if skip_pending && agent.has_pending_work() {
                continue;
            }
            if !should_cancel(&desc) {
                continue;
            }
            let gen_before = agent.generation.load(Ordering::SeqCst);
            if (agent.pid.load(Ordering::SeqCst) != 0
                || !ShutdownMode::CancelInstance
                    .confirmed(agent.shutdown_confirmed.load(Ordering::SeqCst)))
                && let Err(err) = self.cancel_instance(&id).await
            {
                tracing::warn!(
                    instance_id = %id,
                    %err,
                    "forced party task cancellation did not confirm exit"
                );
                report.unconfirmed.insert(id);
                continue;
            }
            let gen_after = agent.generation.load(Ordering::SeqCst);
            report.confirmed.insert(id, gen_before.max(gen_after));
        }
        report
    }

    pub fn has_active_work(&self) -> bool {
        if self.is_closing() {
            return false;
        }
        let agents: Vec<Arc<Agent>> = self
            .agents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        agents.iter().any(|agent| {
            if agent.retired.load(Ordering::Acquire) {
                return false;
            }
            if agent.has_active_child_work() {
                return true;
            }
            let pid_live = agent.pid.load(Ordering::Acquire) != 0;
            let restarting = {
                let state = agent
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                matches!(state["status"].as_str(), Some("starting" | "recovering"))
            };
            (pid_live || restarting) && agent.has_pending_work()
        })
    }
}

pub(super) fn prune_closed_waiters(agent: &Agent, input_id: &str) {
    let mut pending = agent.acknowledgements.lock().unwrap();
    if let Some(waiters) = pending.get_mut(input_id) {
        waiters.retain(|waiter| !waiter.is_closed());
        if waiters.is_empty() {
            pending.remove(input_id);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ForcedCancelReport {
    pub confirmed: HashMap<String, u64>,
    pub unconfirmed: HashSet<String>,
}

pub struct EventSubscription {
    pub(super) agent: Arc<Agent>,
    pub(super) updates: watch::Receiver<u64>,
    pub(super) reader: BufReader<File>,
    pub(super) after_sequence: u64,
    pub(super) initial_stop: Option<String>,
}

impl EventSubscription {
    pub fn after_sequence(&self) -> u64 {
        self.after_sequence
    }

    pub fn latest_sequence(&self) -> u64 {
        *self.updates.borrow()
    }

    pub fn is_caught_up(&self) -> bool {
        self.after_sequence >= self.latest_sequence()
    }

    pub fn initial_stop(&self) -> Option<&str> {
        self.initial_stop.as_deref()
    }

    pub fn take_initial_stop(&mut self) -> Option<String> {
        self.initial_stop.take()
    }

    pub fn latest_sequence_and_stop(&self) -> (u64, Option<String>) {
        let log = self.agent.log.lock().unwrap();
        (log.sequence, log.terminal_stop.clone())
    }

    pub async fn recv(&mut self) -> Result<HostEvent, HostError> {
        loop {
            let written = {
                let log = self.agent.log.lock().unwrap();
                if let Some(first_mem) = log.recent.front().map(|e| e.sequence)
                    && self.after_sequence + 1 >= first_mem
                    && let Some(found) = log
                        .recent
                        .iter()
                        .find(|e| e.sequence > self.after_sequence)
                        .cloned()
                {
                    self.after_sequence = found.sequence;
                    return Ok(found);
                }
                log.sequence
            };
            // Read history without the log lock: new input needs that lock. Every
            // record up to `written` is already complete on disk.
            while self.after_sequence < written {
                let Some(record) = read_history_event(&mut self.reader)? else {
                    break;
                };
                let event = match record {
                    HistoryRecord::Event(event) | HistoryRecord::Omitted { event, .. } => event,
                    HistoryRecord::Torn => break,
                };
                if event.sequence > self.after_sequence {
                    self.after_sequence = event.sequence;
                    return Ok(event);
                }
            }
            self.updates
                .changed()
                .await
                .map_err(|_| HostError::Stopped)?;
        }
    }

    pub async fn next(&mut self) -> Result<HostEvent, HostError> {
        self.recv().await
    }
}

impl Agent {
    pub(super) fn mark_starting(&self, pid: u32) {
        self.shutdown_confirmed.store(0, Ordering::SeqCst);
        *self.state.lock().unwrap() = json!({"status":"starting"});
        self.pid.store(pid, Ordering::SeqCst);
    }

    pub(super) fn has_pending_work(&self) -> bool {
        if !self.inputs.lock().unwrap().is_empty() {
            return true;
        }
        let state = self.state.lock().unwrap();
        matches!(
            state["status"].as_str(),
            Some("running" | "starting" | "recovering")
        ) || state["input_id"].as_str().is_some()
            || state["pending"].as_u64().is_some_and(|count| count > 0)
            || state["queue_depth"].as_u64().is_some_and(|count| count > 0)
            || (self.pid.load(Ordering::SeqCst) != 0
                && !matches!(state["status"].as_str(), Some("idle" | "paused")))
    }

    pub(super) fn observe_child_lifecycle(&self, kind: &str, event: &Value) {
        match kind {
            "child_started" | "habit_launched" | "child_input_forwarded" => {
                let child_id = event
                    .get("child_id")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        event
                            .get("instance")
                            .and_then(|instance| instance.get("id"))
                            .and_then(Value::as_str)
                    })
                    .or_else(|| {
                        (kind == "child_started")
                            .then(|| event.get("id").and_then(Value::as_str))
                            .flatten()
                    })
                    .map(str::trim)
                    .filter(|id| !id.is_empty());
                let Some(child_id) = child_id else {
                    return;
                };
                let process_dir = self
                    .spec
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .state_dir
                    .join("processes")
                    .join(child_id);
                self.active_children
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(child_id.to_owned(), process_dir);
            }
            "child_stopped" => {
                let child_id = event
                    .get("child_id")
                    .or_else(|| event.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|id| !id.is_empty());
                if let Some(child_id) = child_id {
                    self.active_children
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(child_id);
                }
            }
            "host_retired"
            | "host_cancelled"
            | "host_worker_completed"
            | "host_deadline_expired" => {
                self.active_children
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retain(|_, dir| child_process_dir_active(dir));
            }
            _ => {}
        }
    }

    pub(super) fn has_active_child_work(&self) -> bool {
        let mut active = self
            .active_children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active.retain(|_, process_dir| child_process_dir_active(process_dir));
        !active.is_empty()
    }

    pub(super) fn check_active(&self) -> Result<(), HostError> {
        if self.retired.load(Ordering::SeqCst) {
            return Err(HostError::Invalid(
                "agent handle is retired after migration".into(),
            ));
        }
        Ok(())
    }

    pub(super) async fn write(&self, wire: &Value) -> Result<(), HostError> {
        self.write_with_options(wire, true, None).await
    }

    pub(super) async fn write_to_running(
        &self,
        wire: &Value,
        expected_generation: u64,
        expected_pid: u32,
    ) -> Result<(), HostError> {
        self.write_with_options(wire, false, Some((expected_generation, expected_pid)))
            .await
    }

    async fn write_with_options(
        &self,
        wire: &Value,
        wait_for_pipe: bool,
        expected_instance: Option<(u64, u32)>,
    ) -> Result<(), HostError> {
        self.check_active()?;
        let bytes = format!("{wire}\n").into_bytes();
        let mut written = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        match tokio::time::timeout_at(deadline, async {
            loop {
                let mut stdin = self.stdin.lock().await;
                if self.retired.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "agent handle is retired",
                    ));
                }
                if let Some((expected_generation, expected_pid)) = expected_instance
                    && (self.generation.load(Ordering::SeqCst) != expected_generation
                        || self.pid.load(Ordering::SeqCst) != expected_pid
                        || expected_pid == 0)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "agent instance changed before write",
                    ));
                }
                if let Some(stdin) = stdin.as_mut() {
                    while written < bytes.len() {
                        let count = stdin.write(&bytes[written..]).await?;
                        if count == 0 {
                            return Err(std::io::ErrorKind::WriteZero.into());
                        }
                        written += count;
                    }
                    stdin.flush().await?;
                    return Ok::<_, std::io::Error>(());
                }
                if !wait_for_pipe {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "agent stdin is not connected",
                    ));
                }
                drop(stdin);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            _ if written == 0 => Err(HostError::Stopped),
            _ => Err(HostError::AcceptanceUnknown),
        }
    }
}

fn child_process_dir_active(process_dir: &Path) -> bool {
    if process_dir.join("result.json").exists() {
        return false;
    }
    if let Ok(bytes) = std::fs::read(process_dir.join("child.json"))
        && let Ok(parsed) = serde_json::from_slice::<Value>(&bytes)
        && let Some(pid) = parsed.get("pid").and_then(Value::as_u64)
    {
        return child_pgroup_alive(pid);
    }
    process_dir
        .join("job.json")
        .metadata()
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|elapsed| elapsed < Duration::from_secs(10))
}

#[cfg(unix)]
fn child_pgroup_alive(pid: u64) -> bool {
    if pid == 0 || pid > i32::MAX as u64 {
        return false;
    }
    let raw = pid as libc::pid_t;
    let alive = |target: libc::pid_t| {
        let rc = unsafe { libc::kill(target, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    alive(-raw) || alive(raw)
}

#[cfg(not(unix))]
fn child_pgroup_alive(pid: u64) -> bool {
    pid != 0
}

/// Largest stored event that history readers receive whole. Matches the peer response limit.
pub(super) const MAX_HISTORY_EVENT_BYTES: usize = 2 * 1024 * 1024;

/// One record read from an event log.
pub(super) enum HistoryRecord {
    /// A whole event, ending at a newline.
    Event(HostEvent),
    /// An event above the cap. Its header survives and its payload is skipped
    /// without ever being held in memory. `terminated` reports whether the
    /// record ended at a newline or the file stopped mid record.
    Omitted { event: HostEvent, terminated: bool },
    /// The file ended inside a record. A caller that repairs a torn tail truncates it.
    Torn,
}

/// Reads one event. An oversized one is skipped without loading it, and a small
/// placeholder keeps its sequence so readers can move past it.
pub(super) fn read_history_event(
    reader: &mut impl BufRead,
) -> Result<Option<HistoryRecord>, HostError> {
    let mut line = Vec::new();
    let limit = MAX_HISTORY_EVENT_BYTES as u64 + 1;
    if std::io::Read::take(&mut *reader, limit).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.len() <= MAX_HISTORY_EVENT_BYTES {
        if !line.ends_with(b"\n") {
            return Ok(Some(HistoryRecord::Torn));
        }
        return Ok(Some(HistoryRecord::Event(serde_json::from_slice(&line)?)));
    }
    if line.ends_with(b"\n") {
        return Ok(Some(HistoryRecord::Event(serde_json::from_slice(&line)?)));
    }
    let skipped = reader.skip_until(b'\n')?;
    let terminated = skipped > 0;
    // HostEvent writes its sequence and agent id before the payload.
    let head = String::from_utf8_lossy(&line[..line.len().min(1024)]);
    let header = head
        .split_once(",\"event\":")
        .and_then(|(fields, _)| serde_json::from_str::<Value>(&format!("{fields}}}")).ok());
    let (sequence, agent_id) = header
        .as_ref()
        .and_then(|h| Some((h["sequence"].as_u64()?, h["agent_id"].as_str()?)))
        .ok_or_else(|| HostError::Invalid("oversized event has no readable header".into()))?;
    Ok(Some(HistoryRecord::Omitted {
        event: HostEvent {
            sequence,
            agent_id: agent_id.into(),
            event: json!({"type":"host_event_omitted","reason":"too_large","bytes":line.len() + skipped}),
        },
        terminated,
    }))
}

#[cfg(test)]
mod history_tests {
    use super::*;

    fn line(sequence: u64, text: &str) -> String {
        let event = HostEvent {
            sequence,
            agent_id: "proxy".into(),
            event: json!({"type":"tool_execution_end","text":text}),
        };
        format!("{}\n", serde_json::to_string(&event).unwrap())
    }

    fn read(reader: &mut std::io::Cursor<Vec<u8>>) -> Option<HistoryRecord> {
        read_history_event(reader).unwrap()
    }

    fn event_of(record: HistoryRecord) -> HostEvent {
        match record {
            HistoryRecord::Event(event) => event,
            HistoryRecord::Omitted { event, .. } => event,
            HistoryRecord::Torn => panic!("record was torn"),
        }
    }

    #[test]
    fn an_oversized_event_keeps_its_place_without_its_payload() {
        let big = line(2, &"x".repeat(MAX_HISTORY_EVENT_BYTES + 10));
        let log = format!("{}{big}{}", line(1, "a"), line(3, "b"));
        let mut reader = std::io::Cursor::new(log.into_bytes());
        let mut next = || read(&mut reader).map(event_of);
        assert_eq!(next().unwrap().event["text"], "a");
        let omitted = next().unwrap();
        assert_eq!((omitted.sequence, omitted.agent_id.as_str()), (2, "proxy"));
        assert_eq!(omitted.event["type"], "host_event_omitted");
        assert_eq!(omitted.event["bytes"], big.len());
        assert_eq!(next().unwrap().event["text"], "b");
        assert!(next().is_none());
    }

    #[test]
    fn a_record_without_its_newline_is_reported_as_torn() {
        let mut reader = std::io::Cursor::new(line(1, "a").into_bytes());
        let mut short = std::io::Cursor::new(b"{\"sequence\":1}".to_vec());
        assert!(matches!(read(&mut reader), Some(HistoryRecord::Event(_))));
        assert!(matches!(read(&mut short), Some(HistoryRecord::Torn)));
    }

    /// Run by hand against a real log: HISTORY_LOG=path HISTORY_OFFSET=n cargo test real_log -- --ignored --nocapture
    #[test]
    #[ignore]
    fn real_log_oversized_event() {
        let mut file = File::open(std::env::var("HISTORY_LOG").unwrap()).unwrap();
        let offset = std::env::var("HISTORY_OFFSET").unwrap().parse().unwrap();
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(offset)).unwrap();
        let mut reader = BufReader::with_capacity(1 << 20, file);
        for _ in 0..2 {
            let start = std::time::Instant::now();
            let event = event_of(read_history_event(&mut reader).unwrap().unwrap());
            println!(
                "seq {} type {} bytes {} in {:?}",
                event.sequence,
                event.event["type"],
                event.event["bytes"],
                start.elapsed()
            );
        }
    }
}
