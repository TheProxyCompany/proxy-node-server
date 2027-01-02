use super::*;
use serde_json::Map;

fn inherit_missing(current: &mut Map<String, Value>, previous: &Map<String, Value>) -> bool {
    let mut changed = false;
    for (key, value) in previous {
        if !value.is_null() && current.get(key).is_none_or(Value::is_null) {
            current.insert(key.clone(), value.clone());
            changed = true;
        }
    }
    changed
}

pub(super) fn update_snapshot_usage(event: &mut Value, previous: &mut Option<Value>) -> bool {
    let Some(response) = event.get_mut("response").and_then(Value::as_object_mut) else {
        return false;
    };
    let continuing = matches!(
        response.get("status").and_then(Value::as_str),
        Some("in_progress" | "queued")
    );
    let Some(usage) = response.get_mut("usage").filter(|v| !v.is_null()) else {
        if let Some(prior) = previous.as_ref() {
            response.insert("usage".into(), prior.clone());
            return true;
        }
        return false;
    };
    let Some(fields) = usage.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    if let Some(prior) = previous.as_ref().and_then(Value::as_object) {
        let derive_total = fields.get("total_tokens").is_none_or(Value::is_null)
            && ["input_tokens", "output_tokens"].iter().any(|&key| {
                fields
                    .get(key)
                    .is_some_and(|v| v.is_number() && Some(v) != prior.get(key))
            });
        changed |= inherit_missing(fields, prior);
        for key in ["input_tokens_details", "output_tokens_details"] {
            if let (Some(current), Some(earlier)) = (
                fields.get_mut(key).and_then(Value::as_object_mut),
                prior.get(key).and_then(Value::as_object),
            ) {
                changed |= inherit_missing(current, earlier);
            }
        }
        if derive_total
            && let (Some(input), Some(output)) = (
                fields.get("input_tokens").and_then(Value::as_u64),
                fields.get("output_tokens").and_then(Value::as_u64),
            )
        {
            fields.insert("total_tokens".into(), json!(input.saturating_add(output)));
            changed = true;
        }
    }
    if let Some(details) = fields.get_mut("input_tokens_details") {
        if let Some(counts) = details.as_object_mut()
            && counts.get("cached_tokens").is_some_and(Value::is_null)
        {
            counts.remove("cached_tokens");
            changed = true;
        }
        if details.is_null() || details.as_object().is_some_and(Map::is_empty) {
            fields.remove("input_tokens_details");
            changed = true;
        }
    }
    if continuing {
        *previous = Some(usage.clone());
    }
    changed
}

pub fn capture_usage_extras(metadata: &InferenceStreamMetadataHandle, json: &Value) {
    let payload = json.get("response").unwrap_or(json);
    let usage = payload.get("usage");
    let cost_usd = usage
        .and_then(|value| value.get("cost"))
        .and_then(parse_f64_value)
        .or_else(|| {
            usage.and_then(|value| {
                value
                    .get("cost_details")
                    .and_then(|details| details.get("upstream_inference_cost"))
                    .and_then(parse_f64_value)
            })
        });
    let cache_creation_input_tokens = usage
        .and_then(|value| value.get("input_tokens_details"))
        .and_then(|details| {
            details
                .get("cache_creation_input_tokens")
                .or_else(|| details.get("cache_creation_tokens"))
        })
        .and_then(parse_u32_or_f64_value)
        .unwrap_or(0);

    metadata.set_usage_extras(TurnUsageExtras {
        cache_creation_input_tokens,
        cost_usd,
        model_context_window: None,
        ..TurnUsageExtras::default()
    });
}
