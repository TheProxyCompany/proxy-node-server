use std::io::{BufReader, Seek, SeekFrom};
use std::time::Duration;

use super::ops_control::prune_closed_waiters;
use super::*;

fn accepted_state(agent: &Agent, input_id: &str) -> (bool, bool) {
    let log = agent.log.lock().unwrap();
    (
        log.input_starts.contains_key(input_id),
        log.settled_inputs.contains(input_id),
    )
}

fn accepted_json(input_id: &str) -> Value {
    json!({
        "type": "accepted",
        "durable": true,
        "id": input_id,
        "event_id": input_id,
    })
}

fn drain_accepted_waiters(agent: &Agent, input_id: &str) {
    if let Some(waiters) = agent.acknowledgements.lock().unwrap().remove(input_id) {
        let ack = accepted_json(input_id);
        for waiter in waiters {
            let _ = waiter.send(Ok(ack.clone()));
        }
    }
}

fn register_waiter(agent: &Agent, input_id: &str) -> oneshot::Receiver<Result<Value, String>> {
    let (sender, response) = oneshot::channel();
    agent
        .acknowledgements
        .lock()
        .unwrap()
        .entry(input_id.to_string())
        .or_default()
        .push(sender);
    // An acceptance drained between the caller's check and this push would
    // never notify the new waiter, so re-check durable state after pushing.
    if accepted_state(agent, input_id).0 {
        drain_accepted_waiters(agent, input_id);
    }
    response
}

fn pending_or_stale(agent: &Agent, input_id: &str) -> bool {
    prune_closed_waiters(agent, input_id);
    // Keep the reservation while the runtime may still be handling the
    // write. A closed waiter (caller timeout or cancel) does not prove the
    // runtime stopped; only acceptance, rejection or a runtime exit event
    // clears the pending input.
    agent.inputs.lock().unwrap().contains(input_id)
}

async fn wait_for_ack(
    response: oneshot::Receiver<Result<Value, String>>,
) -> Result<Value, HostError> {
    match tokio::time::timeout(Duration::from_secs(30), response).await {
        Ok(Ok(Ok(ack))) => Ok(ack),
        Ok(Ok(Err(error))) => Err(HostError::Rejected(error)),
        _ => Err(HostError::AcceptanceUnknown),
    }
}

impl AgentHost {
    pub async fn submit(&self, id: &str, input: AgentInput) -> Result<Value, HostError> {
        if input.id.is_empty()
            || input.id.len() > 256
            || !matches!(input.kind.as_str(), "prompt" | "event" | "observation")
            || input.message.len() > 4 * 1024 * 1024
        {
            return Err(HostError::Invalid(
                "stable input id, prompt/event/observation type and bounded message are required"
                    .into(),
            ));
        }
        if self.is_handoff_fenced(id) {
            return Err(HostError::Busy);
        }
        let agent = self.agent(id)?;
        if agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed") {
            return Err(HostError::Stopped);
        }
        // A peer request reconciled after a crash or dropped connection may
        // re-deliver the same stable input id. Only a durable log entry
        // (input_starts) proves the runtime accepted it: answer with that
        // acceptance and boot a runtime when the turn is not settled yet.
        let (already_started, settled) = accepted_state(&agent, &input.id);
        if already_started {
            if !settled {
                self.ensure_started(id).await?;
            }
            return Ok(accepted_json(&input.id));
        }
        if pending_or_stale(&agent, &input.id) {
            let response = register_waiter(&agent, &input.id);
            let result = wait_for_ack(response).await;
            prune_closed_waiters(&agent, &input.id);
            return result;
        }
        self.ensure_started(id).await?;
        let submission = agent.submission.lock().await;
        if self.is_handoff_fenced(id) {
            return Err(HostError::Busy);
        }
        if agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed") {
            return Err(HostError::Stopped);
        }
        // Re-check durable and pending state while holding the submission
        // lock: another caller may have written this input while we waited
        // for startup. Only the caller that inserts the pending id writes
        // the prompt; duplicates register a waiter and await the real
        // acknowledgement after releasing the lock.
        let (already_started, settled) = accepted_state(&agent, &input.id);
        if already_started {
            drop(submission);
            if !settled {
                self.ensure_started(id).await?;
            }
            return Ok(accepted_json(&input.id));
        }
        if pending_or_stale(&agent, &input.id) {
            let response = register_waiter(&agent, &input.id);
            drop(submission);
            let result = wait_for_ack(response).await;
            prune_closed_waiters(&agent, &input.id);
            return result;
        }
        let response = register_waiter(&agent, &input.id);
        if !agent.inputs.lock().unwrap().insert(input.id.clone()) {
            drop(submission);
            let result = wait_for_ack(response).await;
            prune_closed_waiters(&agent, &input.id);
            return result;
        }
        agent
            .input_conversations
            .lock()
            .unwrap()
            .push((input.id.clone(), input.conversation_id.clone()));
        let mut wire = serde_json::to_value(&input)?;
        {
            let spec = agent.spec.lock().unwrap();
            wire["agent_id"] = spec
                .seat_config
                .get("agent_id")
                .and_then(Value::as_str)
                .unwrap_or(&spec.id)
                .into();
        }
        if let Err(error) = agent.write(&wire).await {
            drop(response);
            prune_closed_waiters(&agent, &input.id);
            if matches!(error, HostError::Stopped) {
                agent.inputs.lock().unwrap().remove(&input.id);
                agent
                    .input_conversations
                    .lock()
                    .unwrap()
                    .retain(|(id, _)| id != &input.id);
                agent.check_active()?;
                let stopped_is_transient = {
                    let log = agent.log.lock().unwrap();
                    log.stop_reason.as_deref() != Some("completed")
                        && !log.work_stopped
                        && !self.closing.load(Ordering::SeqCst)
                };
                if stopped_is_transient {
                    return Err(HostError::AcceptanceUnknown);
                }
            }
            return Err(error);
        }
        drop(submission);
        let result = wait_for_ack(response).await;
        prune_closed_waiters(&agent, &input.id);
        result
    }

    pub fn recorded_status(&self, id: &str) -> Result<Option<Value>, HostError> {
        if !valid_id(id) {
            return Err(HostError::Invalid("valid agent id is required".into()));
        }
        let file = match File::open(self.root.join(id).join("events.jsonl")) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let log = read_log(file, id, false)?;
        let expired = log.deadline_expired || log.deadline_passed();
        Ok(Some(
            json!({"agent_id":id,"creator_id":log.creator_id,"registered":log.registered,"admitted":log.admitted,"retired":log.retired,
            "deadline_at":log.deadline_at,"deadline_expired":expired,
            "runtime":{"status":log.stop_reason.as_deref().unwrap_or(if expired {"unknown"} else {"stopped"}),
                "cleanup_confirmed":log.receipt.confirmed,"work_stopped":log.work_stopped,
                "resource_stopped":log.resource_stopped,"work_outcome":log.work_outcome}}),
        ))
    }

    pub async fn status(&self, id: &str) -> Result<Value, HostError> {
        let agent = self.agent(id)?;
        let process = agent.process.lock().await;
        let pid = agent.pid.load(Ordering::SeqCst);
        let readiness = agent.readiness.lock().unwrap().clone();
        let workspace = {
            let spec = agent.spec.lock().unwrap();
            json!({"root": spec.workspace.clone()})
        };
        let retired = agent.retired.load(Ordering::SeqCst);
        let hosted = !retired && process.stop.is_some();
        let available =
            pid != 0 && hosted && readiness.as_ref().is_some_and(RuntimeReadiness::verified);
        let (runtime, sequence) = {
            let log = agent.log.lock().unwrap();
            let mut runtime = agent.state.lock().unwrap().clone();
            let tracked = agent.input_conversations.lock().unwrap();
            if runtime.get("input_id").is_none_or(Value::is_null)
                && let Some((head_id, _)) = tracked.first()
            {
                runtime["input_id"] = json!(head_id);
            }
            if let Some(active_id) = runtime.get("input_id").and_then(Value::as_str)
                && let Some((_, Some(conv_id))) = tracked.iter().find(|(id, _)| id == active_id)
            {
                runtime["conversation_id"] = json!(conv_id);
            }
            runtime["work_stopped"] = json!(log.work_stopped);
            (runtime, log.sequence)
        };
        Ok(
            json!({"agent_id":id,"pid":if pid==0 {None} else {Some(pid)},"hosted":hosted,"retired":retired,"creator_id":agent.creator,"address":format!("/client/agents/{id}"),
            "available":available,"readiness":readiness,"handoff":Value::Null,"workspace":workspace,
            "runtime":runtime,"sequence":sequence,
            "descriptor":self.descriptor(id)?}),
        )
    }

    pub fn subscribe(&self, id: &str, after_sequence: u64) -> Result<EventSubscription, HostError> {
        let agent = self.agent(id)?;
        let log = agent.log.lock().unwrap();
        let updates = agent.updates.subscribe();
        let effective_after = if after_sequence > log.sequence {
            tracing::warn!(
                agent_id = id,
                requested_after = after_sequence,
                current_sequence = log.sequence,
                "event cursor is ahead of this agent; clamping to current journal sequence"
            );
            log.sequence
        } else {
            after_sequence
        };
        let initial_stop = log.terminal_stop.clone();
        let mut reader = BufReader::new(File::open(&agent.log_path)?);
        if effective_after == log.sequence {
            reader.seek(SeekFrom::End(0))?;
        } else if let Some((_, offset)) = log.offsets.range(..=effective_after + 1).next_back() {
            reader.seek(SeekFrom::Start(*offset))?;
        }
        drop(log);
        Ok(EventSubscription {
            agent,
            updates,
            reader,
            after_sequence: effective_after,
            initial_stop,
        })
    }

    pub fn caller_owns_result(&self, id: &str, sequence: u64) -> Result<bool, HostError> {
        self.agent(id)?.log.lock().unwrap().ownership.owns(sequence)
    }

    pub fn input_cursor(&self, id: &str, input_id: &str) -> Result<u64, HostError> {
        if input_id.is_empty() || input_id.len() > 256 {
            return Err(HostError::Invalid("bounded input id is required".into()));
        }
        let agent = self.agent(id)?;
        let log = agent.log.lock().unwrap();
        Ok(log
            .input_starts
            .get(input_id)
            .copied()
            .unwrap_or(log.sequence))
    }

    pub fn resolve_retryable_input_id(
        &self,
        id: &str,
        base_input_id: &str,
    ) -> Result<String, HostError> {
        let agent = self.agent(id)?;
        let state_dir = agent.spec.lock().unwrap().state_dir.clone();
        let log = agent.log.lock().unwrap();
        input_state::check_dispatch_authority(&state_dir, base_input_id)?;
        log.resolve_retryable_input_id(base_input_id)
    }

    pub fn resolve_spent_input_id(
        &self,
        id: &str,
        base_input_id: &str,
    ) -> Result<String, HostError> {
        let agent = self.agent(id)?;
        let state_dir = agent.spec.lock().unwrap().state_dir.clone();
        let log = agent.log.lock().unwrap();
        input_state::check_dispatch_authority(&state_dir, base_input_id)?;
        log.resolve_spent_input_id(base_input_id, &state_dir)
    }

    pub fn has_recorded_input_start(&self, id: &str, input_id: &str) -> Result<bool, HostError> {
        let agent = self.agent(id)?;
        let recorded = agent
            .log
            .lock()
            .unwrap()
            .input_starts
            .contains_key(input_id);
        Ok(recorded)
    }

    pub fn has_recorded_input_settlement(
        &self,
        id: &str,
        input_id: &str,
    ) -> Result<bool, HostError> {
        let agent = self.agent(id)?;
        let settled = agent.log.lock().unwrap().settled_inputs.contains(input_id);
        Ok(settled)
    }

    pub fn has_completed_dispatch(&self, id: &str, input_id: &str) -> Result<bool, HostError> {
        let agent = self.agent(id)?;
        let completed = agent
            .log
            .lock()
            .unwrap()
            .completed_dispatches
            .contains(input_id);
        Ok(completed)
    }

    pub fn mark_dispatch_completed(&self, id: &str, input_id: &str) -> Result<(), HostError> {
        if input_id.is_empty() || input_id.len() > 256 {
            return Err(HostError::Invalid("bounded input id is required".into()));
        }
        let agent = self.agent(id)?;
        publish(
            &agent,
            json!({
                "type": "host_dispatch_completed",
                "input_id": input_id,
            }),
        )
    }

    pub async fn abort(&self, id: &str) -> Result<(), HostError> {
        self.abort_with_input(id, None).await
    }

    pub async fn abort_input(&self, id: &str, input_id: &str) -> Result<(), HostError> {
        if input_id.is_empty() || input_id.len() > 256 {
            return Err(HostError::Invalid("bounded input id is required".into()));
        }
        self.abort_with_input(id, Some(input_id)).await
    }

    pub(super) async fn abort_with_input(
        &self,
        id: &str,
        input_id: Option<&str>,
    ) -> Result<(), HostError> {
        let agent = self.agent(id)?;
        let expected_generation = agent.generation.load(Ordering::SeqCst);
        let expected_pid = agent.pid.load(Ordering::SeqCst);
        if expected_pid == 0 {
            return Err(HostError::Stopped);
        }
        let mut command = json!({"type":"abort"});
        if let Some(input_id) = input_id {
            command["input_id"] = input_id.into();
        }
        agent
            .write_to_running(&command, expected_generation, expected_pid)
            .await
    }

    pub async fn stop(&self, id: &str) -> Result<(), HostError> {
        let stopped_habits = self.stop_spawned_habits(id, false).await;
        let agent = match self.agent(id) {
            Ok(agent) => agent,
            Err(HostError::NotFound(_)) if stopped_habits > 0 => return Ok(()),
            Err(err) => return Err(err),
        };
        let mut process = agent.process.lock().await;
        Self::stop_locked(&agent, &mut process, ShutdownMode::PreserveShell).await
    }

    pub async fn stop_fenced(&self, id: &str) -> Result<(), HostError> {
        let stopped_habits = self.stop_spawned_habits(id, false).await;
        let agent = match self.agent(id) {
            Ok(agent) => agent,
            Err(HostError::NotFound(_)) if stopped_habits > 0 => return Ok(()),
            Err(err) => return Err(err),
        };
        drop(agent.submission.lock().await);
        let mut process = agent.process.lock().await;
        Self::stop_locked(&agent, &mut process, ShutdownMode::PreserveShell).await
    }

    pub async fn cancel_instance(&self, id: &str) -> Result<(), HostError> {
        let agent = self.agent(id)?;
        let mut process = agent.process.lock().await;
        Self::stop_locked(&agent, &mut process, ShutdownMode::CancelInstance).await
    }

    pub(super) async fn stop_locked(
        agent: &Arc<Agent>,
        process: &mut ProcessState,
        mode: ShutdownMode,
    ) -> Result<(), HostError> {
        let had_unreaped = agent.unreaped.lock().await.is_some();
        let running = (process.stop.is_some() || process.finished.is_some() || had_unreaped)
            && agent.pid.load(Ordering::SeqCst) != 0;
        agent.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(stop) = process.stop.take() {
            let _ = stop.send(Some(mode));
        }
        let waited_for_supervise = process.wait_for_supervisor().await;
        let mut unreaped = agent.unreaped.lock().await;
        if let Some(child) = unreaped.as_mut() {
            let reaped = if waited_for_supervise && !had_unreaped {
                child.try_wait().and_then(|status| {
                    status.ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "runtime child did not exit after kill",
                        )
                    })
                })
            } else {
                super::supervise::reap_child_bounded(child, Duration::from_secs(2)).await
            };
            match reaped {
                Ok(status) => {
                    *unreaped = None;
                    agent.pid.store(0, Ordering::SeqCst);
                    let _ = publish(
                        agent,
                        json!({"type":"host_process_exit","code":status.code(),"stopping":true}),
                    );
                }
                Err(_) => {
                    return Err(HostError::Rejected(
                        "runtime child did not exit after kill; process remains fenced".into(),
                    ));
                }
            }
        }
        drop(unreaped);
        if agent.pid.load(Ordering::SeqCst) != 0 {
            return Err(HostError::Rejected(
                "runtime stopped without confirming process exit; process remains fenced".into(),
            ));
        }
        super::supervise::clear_stdin_bounded(agent).await;
        *agent.readiness.lock().unwrap() = None;
        let log_cleanup_confirmed = {
            let log = agent.log.lock().unwrap();
            *agent.state.lock().unwrap() = json!({"status":log.stop_reason.as_deref().unwrap_or("stopped"),
                "cleanup_confirmed":log.receipt.confirmed,"work_stopped":log.work_stopped,
                "resource_stopped":log.resource_stopped,"work_outcome":log.work_outcome,
                "pending":agent.inputs.lock().unwrap().len()});
            log.receipt.confirmed == Some(true)
        };
        if (running || mode == ShutdownMode::CancelInstance)
            && !mode.confirmed(agent.shutdown_confirmed.load(Ordering::SeqCst))
            && !(!running && mode == ShutdownMode::CancelInstance && log_cleanup_confirmed)
        {
            return Err(HostError::Rejected(
                "runtime stopped without confirming shell cleanup; work outcome is unknown".into(),
            ));
        }
        Ok(())
    }

    pub async fn retire(&self, id: &str) -> Result<(), HostError> {
        if !valid_id(id) {
            return Err(HostError::Invalid("valid agent id is required".into()));
        }
        self.stop_spawned_habits(id, true).await;
        self.retired_ids.lock().unwrap().insert(id.into());
        let agent = self.agents.lock().unwrap().get(id).cloned();
        if let Some(agent) = agent {
            let mut process = agent.process.lock().await;
            agent.retired.store(true, Ordering::SeqCst);
            Self::stop_locked(&agent, &mut process, ShutdownMode::PreserveShell).await?;
            publish(&agent, json!({"type":"host_retired"}))?;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let agents: Vec<_> = self.agents.lock().unwrap().values().cloned().collect();
        futures_util::future::join_all(agents.into_iter().map(|agent| async move {
            let is_spawned_task = agent.creator.is_some();
            let mode = if is_spawned_task {
                ShutdownMode::CancelInstance
            } else {
                ShutdownMode::PreserveShell
            };
            let mut process = agent.process.lock().await;
            agent.generation.fetch_add(1, Ordering::SeqCst);
            if let Some(stop) = process.stop.take() {
                let _ = stop.send(Some(mode));
            }
            process.wait_for_supervisor().await;
            let mut unreaped = agent.unreaped.lock().await;
            let Some(child) = unreaped.as_mut() else {
                return;
            };
            if super::supervise::reap_child_bounded(child, Duration::from_secs(2))
                .await
                .is_ok()
            {
                *unreaped = None;
                agent.pid.store(0, Ordering::SeqCst);
            }
        }))
        .await;
    }
}
