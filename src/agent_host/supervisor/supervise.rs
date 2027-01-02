use super::input_state::{SeatInputOutcome, SeatInputState};
use super::runtime::{reconcile_worker_inputs, validate_worker_completion};
use super::*;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;

pub(super) async fn reap_child_bounded(
    child: &mut Child,
    budget: Duration,
) -> std::io::Result<std::process::ExitStatus> {
    let deadline = tokio::time::Instant::now() + budget;
    let _ = child.start_kill();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "runtime child did not exit after kill",
            ));
        }
        let _ = child.start_kill();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn finish_pipe_reader(handle: tokio::task::JoinHandle<()>) {
    let mut handle = handle;
    if tokio::time::timeout(Duration::from_secs(1), &mut handle)
        .await
        .is_err()
    {
        handle.abort();
        let _ = handle.await;
    }
}

pub(super) async fn clear_stdin_bounded(agent: &Agent) {
    if let Ok(mut stdin) = tokio::time::timeout(Duration::from_secs(1), agent.stdin.lock()).await {
        *stdin = None;
    }
}

pub(super) async fn supervise(
    agent: Arc<Agent>,
    mut child: Child,
    mut stop: watch::Receiver<Option<ShutdownMode>>,
    generation: u64,
    finished: oneshot::Sender<()>,
) {
    let mut failures = 0u32;
    let mut unreaped_child: Option<Child> = None;
    loop {
        *agent.stdin.lock().await = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let output_agent = Arc::clone(&agent);
        let output = tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let event = serde_json::from_str(&line).unwrap_or_else(
                    |_| json!({"type":"host_error","error":"runtime emitted invalid JSON"}),
                );
                let result = if event["type"] == "host_worker_completed" {
                    let _admission = output_agent.submission.lock().await;
                    validate_worker_completion(&output_agent, &event)
                        .and_then(|()| reconcile_worker_inputs(&output_agent))
                        .and_then(|()| publish(&output_agent, event))
                } else {
                    publish(&output_agent, event)
                };
                if let Err(error) = result {
                    let _ = publish(
                        &output_agent,
                        json!({"type":"host_error","error":error.to_string()}),
                    );
                    break;
                }
            }
        });
        let errors = tokio::spawn(async move {
            let mut stderr = stderr;
            let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
        });
        let status = tokio::select! {
            result = child.wait() => result,
            _ = stop.changed() => {
                let cancel = *stop.borrow() == Some(ShutdownMode::CancelInstance);
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    let mut stdin = agent.stdin.lock().await;
                    if let Some(stdin) = stdin.as_mut() {
                        let command = format!("{}\n", json!({"type":"shutdown","cancel_instance":cancel}));
                        stdin.write_all(command.as_bytes()).await?;
                        stdin.flush().await?;
                    }
                    Ok::<_, std::io::Error>(())
                }).await;
                let shutdown_timeout = Duration::from_secs(if cancel { 90 } else { 5 });
                let waited = match tokio::time::timeout(shutdown_timeout, child.wait()).await {
                    Ok(status) => status,
                    Err(_) => {
                        // Kill before touching `agent.stdin` so a blocked stdin writer cannot
                        // prevent killing the child.
                        let _ = child.start_kill();
                        if let Ok(mut stdin) = agent.stdin.try_lock() {
                            *stdin = None;
                        }
                        reap_child_bounded(&mut child, Duration::from_secs(2)).await
                    }
                };
                if waited.is_err() {
                    output.abort();
                    errors.abort();
                }
                waited
            }
        };
        finish_pipe_reader(output).await;
        finish_pipe_reader(errors).await;
        if status.is_err() {
            clear_stdin_bounded(&agent).await;
            unreaped_child = Some(child);
            break;
        }
        let saw_shutdown_ack = agent.shutdown_confirmed.load(Ordering::SeqCst);
        if stop
            .borrow()
            .is_some_and(|mode| !mode.confirmed(saw_shutdown_ack))
        {
            let _ = publish(
                &agent,
                json!({"type":"host_error","error":"runtime stopped without confirming shell cleanup; work outcome is unknown"}),
            );
        }
        clear_stdin_bounded(&agent).await;
        agent.pid.store(0, Ordering::SeqCst);
        let _ = publish(
            &agent,
            json!({"type":"host_process_exit","code":status.as_ref().ok().and_then(|s|s.code()),"stopping":stop.borrow().is_some()}),
        );
        if stop.borrow().is_some()
            || status.as_ref().is_ok_and(|s| s.success())
            || agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed")
        {
            break;
        }
        failures += 1;
        if failures >= 5 {
            let _ = publish(
                &agent,
                json!({"type":"host_error","work_stopped":true,"error":"runtime repeatedly exited; explicit retry required"}),
            );
            break;
        }
        tokio::select! {
            _ = stop.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(250u64 << failures)) => {}
        }
        let spec = agent.spec.lock().unwrap().clone();
        match spawn(&spec) {
            Ok(next) => {
                child = next;
                if agent.generation.load(Ordering::SeqCst) != generation {
                    if reap_child_bounded(&mut child, Duration::from_secs(2))
                        .await
                        .is_err()
                    {
                        unreaped_child = Some(child);
                    }
                    break;
                }
                let _ = publish(
                    &agent,
                    json!({"type":"host_resumed","generation":generation}),
                );
                agent.mark_starting(child.id().unwrap_or(0));
            }
            Err(_) => {
                let _ = publish(
                    &agent,
                    json!({"type":"host_error","work_stopped":true,"error":"runtime restart failed"}),
                );
                break;
            }
        }
    }
    if let Some(child) = unreaped_child {
        *agent.unreaped.lock().await = Some(child);
    } else if agent.generation.load(Ordering::SeqCst) == generation {
        agent.pid.store(0, Ordering::SeqCst);
    }
    let _ = finished.send(());
    if agent.generation.load(Ordering::SeqCst) == generation {
        let mut process = agent.process.lock().await;
        if agent.generation.load(Ordering::SeqCst) == generation {
            process.stop = None;
            process.finished = None;
        }
    }
}

impl super::AgentHost {
    /// Stops all `<agent_dir>/runtime/habits/<slug>` worker lanes owned by `creator_id`
    /// whenever the parent agent is stopped, reconfigured, retired, or fenced to another Mac.
    pub(super) async fn stop_spawned_habits(&self, creator_id: &str, retire: bool) -> usize {
        if creator_id.starts_with("habit-") || creator_id.starts_with("task-") {
            return 0;
        }
        let targets: Vec<(String, Arc<Agent>)> = self
            .agents
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, agent)| {
                id.starts_with("habit-") && agent.creator.as_deref() == Some(creator_id)
            })
            .map(|(id, agent)| (id.clone(), Arc::clone(agent)))
            .collect();
        let count = targets.len();
        for (id, habit) in targets {
            if retire {
                self.retired_ids.lock().unwrap().insert(id);
                habit.retired.store(true, Ordering::SeqCst);
            }
            let mut process = habit.process.lock().await;
            if process.stop.is_none() {
                habit
                    .shutdown_confirmed
                    .store(ShutdownMode::CancelInstance as u8, Ordering::SeqCst);
            }
            let _ = Self::stop_locked(&habit, &mut process, ShutdownMode::CancelInstance).await;
            for (_, waiters) in std::mem::take(&mut *habit.acknowledgements.lock().unwrap()) {
                for waiter in waiters {
                    let _ = waiter.send(Err("parent agent stopped or reconfigured".into()));
                }
            }
            habit.inputs.lock().unwrap().clear();
            habit.input_conversations.lock().unwrap().clear();
            if retire {
                let _ = publish(&habit, json!({"type":"host_retired"}));
            }
        }
        count
    }
}

const MAX_RETRYABLE_INPUT_ATTEMPTS: u32 = 1024;

pub fn resolve_retryable_input_id_from_outcomes(
    input_starts: &HashMap<String, u64>,
    input_outcomes: &HashMap<String, String>,
    completed_dispatches: &HashSet<String>,
    base_input_id: &str,
    settled_outcomes_are_spent: bool,
    mut extra_seen: impl FnMut(&str) -> Result<bool, HostError>,
) -> Result<String, HostError> {
    resolve_retryable_input_id_with_seat_state(
        input_starts,
        input_outcomes,
        completed_dispatches,
        base_input_id,
        settled_outcomes_are_spent,
        |id| {
            Ok(if extra_seen(id)? {
                SeatInputState::Unsettled
            } else {
                SeatInputState::Unseen
            })
        },
    )
}

pub(super) fn resolve_retryable_input_id_with_seat_state(
    input_starts: &HashMap<String, u64>,
    input_outcomes: &HashMap<String, String>,
    completed_dispatches: &HashSet<String>,
    base_input_id: &str,
    settled_outcomes_are_spent: bool,
    mut seat_state: impl FnMut(&str) -> Result<SeatInputState, HostError>,
) -> Result<String, HostError> {
    if base_input_id.is_empty() || base_input_id.len() > 240 {
        return Err(HostError::Invalid("bounded input id is required".into()));
    }
    #[derive(PartialEq, Eq)]
    enum Slot {
        Unseen,
        Reusable,
        Failed,
        Completed,
    }
    let mut classify = |id: &str| {
        let outcome = input_outcomes.get(id).map(String::as_str);
        if outcome == Some("authority_changed") {
            return Err(HostError::AuthorityRefused);
        }
        if completed_dispatches.contains(id) {
            return Ok(Slot::Completed);
        }
        match outcome {
            Some("error" | "interrupted" | "aborted") => return Ok(Slot::Failed),
            Some(_) => return Ok(Slot::Reusable),
            None => (),
        }
        Ok(match seat_state(id)? {
            SeatInputState::Unseen if !input_starts.contains_key(id) => Slot::Unseen,
            SeatInputState::Settled {
                outcome: SeatInputOutcome::AuthorityRefused,
                ..
            } => return Err(HostError::AuthorityRefused),
            SeatInputState::Settled {
                outcome: SeatInputOutcome::Error | SeatInputOutcome::Interrupted,
                ..
            } => Slot::Failed,
            _ => Slot::Reusable,
        })
    };
    for attempt in u32::from(settled_outcomes_are_spent)..MAX_RETRYABLE_INPUT_ATTEMPTS {
        let candidate = if attempt == 0 {
            base_input_id.to_owned()
        } else {
            format!("{base_input_id}:retry-{attempt}")
        };
        let state = classify(&candidate)?;
        match state {
            Slot::Completed => continue,
            Slot::Reusable if settled_outcomes_are_spent => continue,
            Slot::Reusable => return Ok(candidate),
            Slot::Unseen | Slot::Failed => (),
        }
        let overflow = format!("{candidate}:overflow-retry");
        match classify(&overflow)? {
            Slot::Unseen if state == Slot::Unseen => return Ok(candidate),
            Slot::Reusable if !settled_outcomes_are_spent => {
                if overflow.len() > 256 {
                    return Err(HostError::Invalid("bounded input id is required".into()));
                }
                return Ok(overflow);
            }
            _ => (),
        }
    }
    Err(HostError::Invalid(
        "retryable input id attempts exhausted".into(),
    ))
}
