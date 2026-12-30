//! Reconcile only a party runtime that exited before it opened admission.
//! A dead PID alone never proves cleanup. This is not an acceptance receipt.
use super::*;
use std::fs;

/// Called under the process lock, after supervision has joined. The harness
/// takes the same exclusive log lock before opening tools, inbox or shells.
pub(super) fn reconcile(agent: &Agent) -> Result<bool, HostError> {
    if agent.pid.load(Ordering::SeqCst) != 0
        || agent.creator.is_none()
        || agent.has_active_child_work()
    {
        return Ok(false);
    }
    let spec = agent.spec.lock().unwrap().clone();
    if !spec.id.starts_with("task-") || spec.seat_config["task_id"].as_str().is_none() {
        return Ok(false);
    }
    let state = &spec.state_dir;
    let journal = state.join("log.jsonl");
    if !journal.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Ok(false);
    }
    let lock = File::options().read(true).write(true).open(journal)?;
    if lock.try_lock().is_err() || lock.metadata()?.len() != 0 {
        return Ok(false);
    }
    let processes = state.join("processes");
    if !matches!(fs::symlink_metadata(state.join("inbox.jsonl")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        || !processes.symlink_metadata()?.is_dir()
        || fs::read_dir(processes)?.next().is_some()
    {
        return Ok(false);
    }
    let seat: Value = serde_json::from_slice(&fs::read(state.join("seat.json"))?)?;
    for key in ["agent_id", "participant_id", "conversation_id", "task_id"] {
        if seat[key].as_str().is_none_or(str::is_empty) || seat[key] != spec.seat_config[key] {
            return Ok(false);
        }
    }
    // Require the complete host history, not just a suffix after an earlier turn.
    let mut log = agent.log.lock().unwrap();
    if log.sequence != log.recent.len() as u64
        || log.recent.len() < 3
        || log.recent.iter().skip(3).any(|record| {
            record.event["type"] != "host_instance_registered"
                || record.event["creator_id"] != log.recent[0].event["creator_id"]
        })
        || log.admitted
        || log.receipt.confirmed.is_some()
        || log.recent[0].event["type"] != "host_instance_registered"
        || log.recent[1].event["type"] != "host_error"
        || log.recent[1].event["error"]
            != "runtime stopped without confirming shell cleanup; work outcome is unknown"
        || log.recent[2].event["type"] != "host_process_exit"
        || log.recent[2].event["stopping"] != true
    {
        return Ok(false);
    }
    let evidence = json!({
        "type": "host_cancelled",
        "cleanup_confirmed": true,
        "resource_stopped": true,
        "work_outcome": "unknown",
        "evidence": "pre_admission_exit_empty_locked_journal_no_inbox_no_processes"
    });
    let record = log.append(&spec.id, &evidence, true)?;
    agent
        .shutdown_confirmed
        .store(ShutdownMode::CancelInstance as u8, Ordering::SeqCst);
    agent.updates.send_replace(record.sequence);
    Ok(true)
}
