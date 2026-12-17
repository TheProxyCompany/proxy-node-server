use super::RemoteItem;
use serde_json::json;

#[test]
fn remote_item_deserializes_legacy_minimal_payload() {
    let raw = json!({
        "sequence_number": 7,
        "role": "assistant",
        "item_type": "message",
        "content": "hi"
    });
    let item: RemoteItem = serde_json::from_value(raw).unwrap();
    assert_eq!(item.id, None);
    assert_eq!(item.sequence_number, 7);
    assert!(item.is_assistant_message());
    assert!(!item.is_user_message());
    assert!(!item.is_passive_mirror());
    assert!(!item.is_error_item());
    assert_eq!(item.source_message_id(), None);
    assert_eq!(item.author_id, None);
    assert_eq!(item.author_display_name, None);
}

#[test]
fn remote_item_parses_passive_mirror_error_and_source_message_id() {
    let passive: RemoteItem = serde_json::from_value(json!({
        "id": "m-passive",
        "sequence_number": 8,
        "role": "assistant",
        "item_type": "message",
        "author_id": "t1:aiden",
        "author_display_name": "Aiden's Proxy",
        "content": "echoed line",
        "metadata": r#"{"passive_mirror":true}"#
    }))
    .unwrap();
    assert!(passive.is_assistant_message());
    assert!(passive.is_passive_mirror());
    assert!(!passive.is_error_item());
    assert_eq!(passive.author_id.as_deref(), Some("t1:aiden"));

    let own: RemoteItem = serde_json::from_value(json!({
        "id": "m-own",
        "sequence_number": 9,
        "role": "assistant",
        "item_type": "message",
        "author_id": "t1:proxy",
        "content": "real reply",
        "metadata": r#"{"source_message_id":"u-42","agent_input_final":true}"#
    }))
    .unwrap();
    assert!(own.is_assistant_message());
    assert!(!own.is_passive_mirror());
    assert_eq!(own.source_message_id().as_deref(), Some("u-42"));

    let err_sys: RemoteItem = serde_json::from_value(json!({
        "id": "m-err",
        "sequence_number": 10,
        "role": "system",
        "item_type": "system",
        "content": "turn failed",
        "metadata": r#"{"system_kind":"error"}"#
    }))
    .unwrap();
    assert!(err_sys.is_error_item());
    assert!(!err_sys.is_user_message());

    let err_type: RemoteItem = serde_json::from_value(json!({
        "sequence_number": 11,
        "item_type": "error"
    }))
    .unwrap();
    assert!(err_type.is_error_item());

    let user: RemoteItem = serde_json::from_value(json!({
        "id": "u-42",
        "sequence_number": 6,
        "role": "user",
        "item_type": "message",
        "content": "ping"
    }))
    .unwrap();
    assert!(user.is_user_message());
    assert!(!user.is_assistant_message());
}
