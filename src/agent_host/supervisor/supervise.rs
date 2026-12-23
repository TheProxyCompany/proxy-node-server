use super::runtime::{
    kill_process_group_id, kill_spawned_group, reconcile_worker_inputs, validate_worker_completion,
};
use super::*;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;

pub(super) async fn supervise(
    agent: Arc<Agent>,
    mut child: Child,
    mut stop: watch::Receiver<Option<ShutdownMode>>,
    generation: u64,
    mut host_closing: watch::Receiver<bool>,
    finished: oneshot::Sender<()>,
) {
    let mut failures = 0u32;
    let mut spawned_group = child.id();
    loop {
        *agent.stdin.lock().await = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let output_agent = Arc::clone(&agent);
        let mut output = tokio::spawn(async move {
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
        let mut errors = tokio::spawn(async move {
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
                let host_grace = async {
                    if cancel {
                        let _ = host_closing.wait_for(|closing| *closing).await;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                };
                tokio::select! {
                    status = child.wait() => status,
                    _ = tokio::time::timeout(Duration::from_secs(90), host_grace) => {
                        let _ = child.start_kill();
                        child.wait().await
                    }
                }
            }
        };
        if *stop.borrow() == Some(ShutdownMode::CancelInstance) {
            kill_process_group_id(spawned_group.take()).await;
        }
        let drained = tokio::select! {
            biased;
            _ = async { tokio::join!(&mut output, &mut errors) } => true,
            Ok(_) = stop.wait_for(|mode| *mode == Some(ShutdownMode::CancelInstance)), if spawned_group.is_some() => false,
            _ = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        if !drained {
            output.abort();
            errors.abort();
        }
        *agent.stdin.lock().await = None;
        let stopping = *stop.borrow();
        if stopping
            .is_some_and(|mode| !mode.confirmed(agent.shutdown_confirmed.load(Ordering::SeqCst)))
        {
            let _ = publish(
                &agent,
                json!({"type":"host_error","error":"runtime stopped without confirming shell cleanup; work outcome is unknown"}),
            );
        }
        agent.pid.store(0, Ordering::SeqCst);
        let _ = publish(
            &agent,
            json!({"type":"host_process_exit","code":status.as_ref().ok().and_then(|s|s.code()),"stopping":stopping.is_some()}),
        );
        if stopping.is_some()
            || status.as_ref().is_ok_and(|s| s.success())
            || agent.log.lock().unwrap().stop_reason.as_deref() == Some("completed")
        {
            break;
        }
        failures += 1;
        kill_process_group_id(spawned_group.take()).await;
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
                    kill_spawned_group(&mut child).await;
                    break;
                }
                agent.mark_starting(child.id().unwrap_or(0));
                spawned_group = child.id();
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
    if agent.generation.load(Ordering::SeqCst) == generation {
        agent.pid.store(0, Ordering::SeqCst);
    }
    tokio::select! {
        _ = stop.wait_for(Option::is_some) => {},
        mut process = agent.process.lock() => {
            if agent.generation.load(Ordering::SeqCst) == generation {
                process.stop = None;
            }
        }
    }
    let final_mode = *stop.borrow();
    if final_mode == Some(ShutdownMode::CancelInstance)
        || (final_mode.is_none() && agent.creator.is_some())
    {
        kill_process_group_id(spawned_group).await;
    }
    let _ = finished.send(());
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
    if base_input_id.is_empty() || base_input_id.len() > 240 {
        return Err(HostError::Invalid("bounded input id is required".into()));
    }
    let start_attempt = if settled_outcomes_are_spent { 1 } else { 0 };
    for attempt in start_attempt..MAX_RETRYABLE_INPUT_ATTEMPTS {
        let candidate = if attempt == 0 {
            base_input_id.to_owned()
        } else {
            format!("{base_input_id}:retry-{attempt}")
        };
        let completed = completed_dispatches.contains(&candidate);
        if !completed && !input_starts.contains_key(&candidate) && !extra_seen(&candidate)? {
            return Ok(candidate);
        }
        if settled_outcomes_are_spent || completed {
            continue;
        }
        match input_outcomes.get(&candidate).map(String::as_str) {
            Some("error") => {
                let overflow_candidate = format!("{candidate}:overflow-retry");
                if completed_dispatches.contains(&overflow_candidate) {
                    continue;
                }
                if input_starts.contains_key(&overflow_candidate) {
                    match input_outcomes.get(&overflow_candidate).map(String::as_str) {
                        Some("error") => continue,
                        _ if overflow_candidate.len() <= 256 => return Ok(overflow_candidate),
                        _ => return Err(HostError::Invalid("bounded input id is required".into())),
                    }
                }
                continue;
            }
            _ => return Ok(candidate),
        }
    }
    Err(HostError::Invalid(
        "retryable input id attempts exhausted".into(),
    ))
}
