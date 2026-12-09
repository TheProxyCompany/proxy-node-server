use super::runtime::{reconcile_worker_inputs, validate_worker_completion};
use super::*;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;

pub(super) async fn supervise(
    agent: Arc<Agent>,
    mut child: Child,
    mut stop: watch::Receiver<Option<ShutdownMode>>,
    generation: u64,
    finished: oneshot::Sender<()>,
) {
    let mut failures = 0u32;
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
                match tokio::time::timeout(shutdown_timeout, child.wait()).await {
                    Ok(status) => status,
                    Err(_) => { let _ = child.kill().await; child.wait().await }
                }
            }
        };
        let _ = output.await;
        let _ = errors.await;
        if stop
            .borrow()
            .is_some_and(|mode| !mode.confirmed(agent.shutdown_confirmed.load(Ordering::SeqCst)))
        {
            let _ = publish(
                &agent,
                json!({"type":"host_error","work_stopped":true,"cleanup_confirmed":false,"error":"runtime stopped without confirming shell cleanup; work outcome is unknown"}),
            );
        }
        *agent.stdin.lock().await = None;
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
                    let _ = child.kill().await;
                    break;
                }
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
    if agent.generation.load(Ordering::SeqCst) == generation {
        agent.pid.store(0, Ordering::SeqCst);
    }
    let _ = finished.send(());
    let mut process = agent.process.lock().await;
    if agent.generation.load(Ordering::SeqCst) == generation {
        process.stop = None;
    }
}

impl super::AgentHost {
    /// Stops all `<agent_dir>/runtime/habits/<slug>` worker lanes owned by `creator_id`
    /// whenever the parent agent is stopped, reconfigured, retired, or fenced to another Mac.
    pub(super) async fn stop_spawned_habits(
        &self,
        creator_id: &str,
        retire: bool,
    ) -> Result<usize, HostError> {
        let (count, _, result) = self.stop_children(creator_id, true, retire).await;
        result.map(|()| count)
    }

    async fn stop_children(
        &self,
        creator_id: &str,
        habits_only: bool,
        retire: bool,
    ) -> (usize, Vec<String>, Result<(), HostError>) {
        let targets: Vec<(String, Arc<Agent>)> = self
            .agents
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, agent)| {
                (!habits_only || id.starts_with("habit-"))
                    && agent.creator.as_deref() == Some(creator_id)
            })
            .map(|(id, agent)| (id.clone(), Arc::clone(agent)))
            .collect();
        let count = targets.len();
        let mut failed = Vec::new();
        let mut result = Ok(());
        for (id, habit) in targets {
            if retire {
                self.retired_ids.lock().unwrap().insert(id.clone());
                habit.retired.store(true, Ordering::SeqCst);
            }
            let mut process = habit.process.lock().await;
            if let Err(error) =
                Self::stop_locked(&habit, &mut process, ShutdownMode::CancelInstance).await
            {
                failed.push(id);
                result = result.and(Err(error));
            }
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
        (count, failed, result)
    }

    pub async fn stop_all_for_agent(&self, id: &str) -> (Vec<String>, Result<(), HostError>) {
        let (_, mut failed, result) = self.stop_children(id, false, false).await;
        match self.cancel_instance(id).await {
            Ok(()) | Err(HostError::NotFound(_)) => (failed, result),
            Err(error) => {
                failed.push(id.to_owned());
                (failed, result.and(Err(error)))
            }
        }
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
