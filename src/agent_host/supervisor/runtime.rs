use super::*;
use std::process::Stdio;
use tokio::process::Command;

pub(super) fn spawn(spec: &AgentSpec) -> Result<Child, HostError> {
    super::write_seat_config(spec)?;
    let mut command = Command::new(&spec.command);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command
            .as_std_mut()
            .arg0(spec.display_name.as_deref().unwrap_or(&spec.id));
    }
    command
        .args(&spec.args)
        .args(["--rpc", "--agent"])
        .arg(&spec.agent_dir)
        .arg("--state")
        .arg(&spec.state_dir)
        .arg("--workspace")
        .arg(&spec.workspace)
        .current_dir(&spec.workspace)
        .envs(&spec.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(command.spawn()?)
}

pub(super) fn validate_worker_completion(agent: &Agent, event: &Value) -> Result<(), HostError> {
    if event["cleanup_confirmed"] != true
        || event["admission_closed"] != true
        || !agent
            .spec
            .lock()
            .unwrap()
            .state_dir
            .join("fork.json")
            .is_file()
    {
        return Err(HostError::Invalid(
            "only a drained finite worker can confirm completion".into(),
        ));
    }
    Ok(())
}

pub(super) fn publish(agent: &Agent, event: Value) -> Result<(), HostError> {
    if event["type"] == "host_worker_completed" {
        validate_worker_completion(agent, &event)?;
        if !agent.inputs.lock().unwrap().is_empty() {
            return Err(HostError::AcceptanceUnknown);
        }
    }
    let mut log = agent.log.lock().unwrap();
    let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
    if kind == "response" && event["command"] == "shutdown" {
        let mode = if event["cancel_instance"] == true {
            ShutdownMode::CancelInstance
        } else {
            ShutdownMode::PreserveShell
        };
        agent.shutdown_confirmed.store(
            if event["success"] == true {
                mode as u8
            } else {
                0
            },
            Ordering::SeqCst,
        );
    }
    let durable = matches!(
        kind,
        "accepted"
            | "steering_admitted"
            | "agent_settled"
            | "observation_recorded"
            | "root_readiness"
            | "host_process_exit"
            | "host_party_child_started"
            | "host_retired"
            | "host_error"
            | "host_deadline"
            | "host_deadline_expired"
            | "host_cancelled"
            | "host_resumed"
            | "host_restoration_complete"
            | "host_worker_completed"
            | "host_dispatch_completed"
    );
    let record = log.append(&agent.spec.lock().unwrap().id, &event, durable)?;
    agent.observe_child_lifecycle(kind, &event);
    let habit_handed_off_to_rlm_child = matches!(kind, "habit_launched" | "child_input_forwarded")
        || (kind == "child_started"
            && event.get("source").and_then(Value::as_str) == Some("habit")
            && event.get("mode").is_none_or(Value::is_null));
    let mut settled_all_inputs = false;
    if kind == "input_started" {
        if let Some(id) = event
            .get("event_id")
            .or_else(|| event.get("id"))
            .and_then(Value::as_str)
        {
            let mut state = agent.state.lock().unwrap();
            state["status"] = json!("running");
            state["input_id"] = json!(id);
        }
    } else if kind == "steering_admitted" {
        // The message joined a running turn, which settles for both.
        if let Some(id) = event.get("id").and_then(Value::as_str) {
            agent.inputs.lock().unwrap().remove(id);
            agent
                .input_conversations
                .lock()
                .unwrap()
                .retain(|(entry_id, _)| entry_id != id);
        }
    } else if (matches!(kind, "agent_settled" | "observation_recorded")
        || habit_handed_off_to_rlm_child)
        && let Some(id) = event
            .get("event_id")
            .or_else(|| event.get("id"))
            .and_then(Value::as_str)
    {
        let mut inputs = agent.inputs.lock().unwrap();
        inputs.remove(id);
        agent
            .input_conversations
            .lock()
            .unwrap()
            .retain(|(entry_id, _)| entry_id != id);
        if inputs.is_empty() {
            settled_all_inputs = kind == "agent_settled";
            let mut state = agent.state.lock().unwrap();
            if state["input_id"].as_str() == Some(id) || state["input_id"].is_null() {
                state["status"] = json!("idle");
                state["input_id"] = Value::Null;
            }
        }
    }
    agent.updates.send_replace(record.sequence);
    drop(log);
    if matches!(
        kind,
        "host_process_exit" | "host_deadline_expired" | "host_cancelled" | "host_retired"
    ) || (kind == "host_error" && event["work_stopped"] == true)
    {
        discard_unaccepted_inputs(agent);
    }
    if kind == "child_stopped" {
        agent.hooks.on_child_stopped(&event);
    } else if settled_all_inputs
        || matches!(
            kind,
            "host_worker_completed"
                | "host_deadline_expired"
                | "host_cancelled"
                | "host_process_exit"
                | "host_retired"
        )
        || (kind == "host_error" && event["work_stopped"] == true)
    {
        agent
            .hooks
            .on_turn_settled(&record.agent_id, Some(agent.pid.load(Ordering::SeqCst)));
    }
    if matches!(
        kind,
        "input_started"
            | "child_started"
            | "child_stopped"
            | "host_party_child_started"
            | "agent_settled"
            | "observation_recorded"
    ) {
        agent.hooks.on_harness_child_changed();
    }
    if kind == "root_state" {
        let is_authoritatively_idle = event.get("status").and_then(Value::as_str) == Some("idle")
            && event.get("input_id").is_none_or(Value::is_null)
            && event.get("pending").and_then(Value::as_u64) == Some(0)
            && event.get("queue_depth").and_then(Value::as_u64) == Some(0)
            && event.get("recovery").and_then(Value::as_bool) != Some(true);
        if is_authoritatively_idle {
            // An idle queue cannot prove unread pipe prompts were consumed,
            // so keep ids without durable acceptance. Clear only accepted ids
            // that already have a durable outcome in the event log, keeping
            // the guard for admitted inputs with no settlement receipt.
            let accepted: Vec<String> = {
                let log = agent.log.lock().unwrap();
                let inputs = agent.inputs.lock().unwrap();
                inputs
                    .iter()
                    .filter(|id| log.input_outcomes.contains_key(*id))
                    .cloned()
                    .collect()
            };
            if !accepted.is_empty() {
                agent
                    .inputs
                    .lock()
                    .unwrap()
                    .retain(|id| !accepted.contains(id));
                agent
                    .input_conversations
                    .lock()
                    .unwrap()
                    .retain(|(id, _)| !accepted.contains(id));
            }
        }
        *agent.state.lock().unwrap() = event.clone();
    } else if kind == "root_readiness" {
        *agent.readiness.lock().unwrap() = serde_json::from_value(event.clone()).ok();
    } else if matches!(kind, "host_process_exit" | "host_error") {
        *agent.readiness.lock().unwrap() = None;
        if kind == "host_error" && event["work_stopped"] == true {
            agent.state.lock().unwrap()["status"] = json!("unknown");
        } else if kind == "host_process_exit"
            && event["stopping"] != true
            && agent.log.lock().unwrap().stop_reason.is_none()
        {
            agent.state.lock().unwrap()["status"] = json!("recovering");
        }
    } else if kind == "host_worker_completed" {
        agent
            .shutdown_confirmed
            .store(ShutdownMode::CancelInstance as u8, Ordering::SeqCst);
        *agent.state.lock().unwrap() = json!({"status":"completed","cleanup_confirmed":true});
    } else if matches!(kind, "host_deadline_expired" | "host_cancelled") {
        let mut state = agent.state.lock().unwrap();
        state["cleanup_confirmed"] = event["cleanup_confirmed"].clone();
        state["resource_stopped"] = event["resource_stopped"].clone();
        state["work_outcome"] = event["work_outcome"].clone();
        state["status"] = if event["cleanup_confirmed"] != true {
            json!("unknown")
        } else if kind == "host_deadline_expired" {
            json!("timed_out")
        } else {
            json!("cancelled")
        };
    }

    let id = if kind == "response" {
        event.get("id").or_else(|| event.get("event_id"))
    } else {
        event.get("event_id").or_else(|| event.get("id"))
    }
    .and_then(Value::as_str);
    if let Some(id) = id {
        if kind == "accepted" && event.get("durable") == Some(&Value::Bool(true)) {
            if let Some(waiters) = agent.acknowledgements.lock().unwrap().remove(id) {
                for waiter in waiters {
                    let _ = waiter.send(Ok(event.clone()));
                }
            }
        } else if kind == "response" && event.get("success") == Some(&Value::Bool(false)) {
            agent.inputs.lock().unwrap().remove(id);
            agent
                .input_conversations
                .lock()
                .unwrap()
                .retain(|(entry_id, _)| entry_id != id);
            if let Some(waiters) = agent.acknowledgements.lock().unwrap().remove(id) {
                let error = event
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("runtime refused input");
                for waiter in waiters {
                    let _ = waiter.send(Err(error.into()));
                }
            }
        }
    }
    Ok(())
}

fn discard_unaccepted_inputs(agent: &Agent) {
    let unaccepted: Vec<String> = {
        let log = agent.log.lock().unwrap();
        let inputs = agent.inputs.lock().unwrap();
        inputs
            .iter()
            .filter(|id| !log.input_starts.contains_key(*id))
            .cloned()
            .collect()
    };
    if unaccepted.is_empty() {
        return;
    }
    let mut inputs = agent.inputs.lock().unwrap();
    let mut conversations = agent.input_conversations.lock().unwrap();
    let mut acknowledgements = agent.acknowledgements.lock().unwrap();
    for id in unaccepted {
        inputs.remove(&id);
        conversations.retain(|(entry_id, _)| entry_id != &id);
        // Dropping the waiters closes their channels so submit returns
        // AcceptanceUnknown (504), not a definitive rejection.
        acknowledgements.remove(&id);
    }
}

pub(super) fn reconcile_worker_inputs(agent: &Agent) -> Result<(), HostError> {
    let pending = agent.inputs.lock().unwrap().clone();
    if pending.is_empty() {
        return Ok(());
    }
    let state = agent.spec.lock().unwrap().state_dir.clone();
    let settled = super::input_state::reconcile_harness_worker_inputs(&state, &pending)?;
    for id in pending {
        let error = if settled.contains(&id) {
            "input already settled before finite worker closed; inspect the retained input result"
        } else {
            "finite worker closed admission before accepting this input"
        };
        publish(
            agent,
            json!({
                "type":"response","command":"prompt","id":id,"success":false,
                "error":error
            }),
        )?;
    }
    Ok(())
}
