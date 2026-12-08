#![cfg(feature = "node-host")]

use proxy_node_server::inference::cloud::responses::parse_sse_event;
use proxy_node_server::inference::responses_wire::{ResponseEvent, response_input_items};
use serde_json::json;

#[test]
fn custom_calls_survive_streaming_and_replay() {
    let replay = json!({"type":"custom_tool_call", "call_id":"call_1", "name":"edit", "input":"  line one\nline two\t"});
    for optional in [
        json!({}),
        json!({"id":"ct_1"}),
        json!({"id":"ct_1", "status":"completed"}),
    ] {
        let mut item = replay.clone();
        item.as_object_mut()
            .unwrap()
            .extend(optional.as_object().unwrap().clone());
        let mut seq = 0;
        for event in [
            "response.output_item.added",
            "response.output_item.done",
            "response.completed",
        ] {
            let data = if event == "response.completed" {
                json!({"response":{"id":"r1","object":"response","created_at":1,"model":"model","status":"completed","output":[item]}})
            } else {
                json!({"output_index":0,"item":item})
            };
            let mut decoded =
                parse_sse_event(event, &data.to_string(), &mut seq, &Default::default());
            assert_eq!(decoded.len(), 1, "{event}: {data}");
            let output = match decoded.pop().unwrap().unwrap() {
                ResponseEvent::OutputItemAdded(e) => vec![e.item],
                ResponseEvent::OutputItemDone(e) => vec![e.item],
                ResponseEvent::ResponseCompleted(e) => e.response.output,
                other => panic!("Unexpected event: {other:?}"),
            };
            assert_eq!(serde_json::to_value(&output).unwrap(), json!([item]));
            assert_eq!(
                serde_json::to_value(response_input_items(&output, None)).unwrap(),
                json!([replay])
            );
        }
    }
}
