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

const SYNTHETIC_PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic";

#[test]
fn remote_item_decodes_structured_image_bytes() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let item: RemoteItem = serde_json::from_value(json!({
        "sequence_number": 7,
        "role": "assistant",
        "item_type": "message",
        "content": "image reply",
        "attachments": [{
            "kind": "image",
            "mime_type": "image/png",
            "filename": "synthetic.png",
            "data_base64": STANDARD.encode(SYNTHETIC_PNG),
        }],
    }))
    .unwrap();
    assert!(item.is_assistant_message());
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].data, SYNTHETIC_PNG);
    assert_eq!(item.content.as_deref(), Some("image reply"));
}

#[test]
fn text_only_remote_item_has_no_attachments() {
    let item: RemoteItem = serde_json::from_value(json!({
        "sequence_number": 8,
        "role": "user",
        "item_type": "message",
        "content": "plain text",
    }))
    .unwrap();
    assert!(item.attachments.is_empty());
    assert_eq!(item.content.as_deref(), Some("plain text"));
}

#[test]
fn invalid_remote_image_base64_is_visible() {
    let error = serde_json::from_value::<RemoteItem>(json!({
        "sequence_number": 9,
        "role": "assistant",
        "item_type": "message",
        "attachments": [{"kind": "image", "data_base64": "%%%"}],
    }))
    .unwrap_err();
    assert!(error.to_string().contains("Invalid symbol"), "{error}");
}
