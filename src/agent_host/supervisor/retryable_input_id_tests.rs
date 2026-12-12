use super::*;

fn temp_event_log() -> (tempfile::TempDir, EventLog) {
    let dir = tempfile::tempdir().unwrap();
    let log = open_log(&dir.path().join("events.jsonl"), "seat-a").unwrap();
    (dir, log)
}

#[test]
fn reuses_base_input_id_when_unseen_or_in_flight_or_settled_ok() {
    let (_dir, mut log) = temp_event_log();
    let base = "party:conv-1:seat-a:item-1";

    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), base);

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "accepted",
            "event_id": base,
            "durable": true
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        log.resolve_retryable_input_id(base).unwrap(),
        base,
        "in-flight input must keep same id so duplicate wakeup attaches instead of double-running"
    );

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "agent_settled",
            "input_id": base,
            "status": "ok",
            "answer": "shared"
        }),
        false,
    )
    .unwrap();
    assert_eq!(
        log.resolve_retryable_input_id(base).unwrap(),
        base,
        "completed 'ok' input must keep same id for idempotent replay"
    );
}

#[test]
fn advances_to_retry_suffix_only_after_terminal_error() {
    let (_dir, mut log) = temp_event_log();
    let base = "party:conv-1:seat-a:item-2";

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "accepted",
            "event_id": base,
            "durable": true
        }),
        false,
    )
    .unwrap();
    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "input_result",
            "input_id": base,
            "status": "error",
            "answer": "429 RESOURCE_EXHAUSTED"
        }),
        false,
    )
    .unwrap();

    let retry1 = format!("{base}:retry-1");
    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), retry1);

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "accepted",
            "event_id": retry1,
            "durable": true
        }),
        false,
    )
    .unwrap();
    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), retry1);

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "agent_settled",
            "input_id": retry1,
            "status": "error",
            "answer": "503 unavailable"
        }),
        false,
    )
    .unwrap();
    let retry2 = format!("{base}:retry-2");
    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), retry2);

    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "accepted",
            "event_id": retry2,
            "durable": true
        }),
        false,
    )
    .unwrap();
    log.append(
        "seat-a",
        &serde_json::json!({
            "type": "agent_settled",
            "input_id": retry2,
            "status": "ok",
            "answer": "recovered"
        }),
        false,
    )
    .unwrap();
    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), retry2);
}

#[test]
fn respects_in_flight_or_succeeded_overflow_retry_before_advancing() {
    let (_dir, mut log) = temp_event_log();
    let base = "party:conv-1:seat-a:item-3";
    let overflow = format!("{base}:overflow-retry");

    log.append(
        "seat-a",
        &serde_json::json!({"type": "accepted", "event_id": base, "durable": true}),
        false,
    )
    .unwrap();
    log.append(
        "seat-a",
        &serde_json::json!({"type": "input_result", "input_id": base, "status": "error"}),
        false,
    )
    .unwrap();
    log.append(
        "seat-a",
        &serde_json::json!({"type": "accepted", "event_id": overflow, "durable": true}),
        false,
    )
    .unwrap();

    assert_eq!(log.resolve_retryable_input_id(base).unwrap(), overflow);

    log.append(
        "seat-a",
        &serde_json::json!({"type": "agent_settled", "input_id": overflow, "status": "error"}),
        false,
    )
    .unwrap();
    assert_eq!(
        log.resolve_retryable_input_id(base).unwrap(),
        format!("{base}:retry-1")
    );
}
