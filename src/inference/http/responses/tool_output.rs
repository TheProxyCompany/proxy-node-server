use super::*;
fn scalar_tool_result(
    call_id: &str,
    text: String,
    explicit_is_error: Option<bool>,
    cache_control: Option<Value>,
) -> ParsedContent {
    let is_error = explicit_is_error.unwrap_or_else(|| text.trim_start().starts_with("error:"));
    ParsedContent {
        blocks: vec![ContentBlock::ToolResult {
            tool_use_id: call_id.to_string(),
            content: text.clone(),
            is_error,
            cache_control,
            provider_metadata: None,
        }],
        native_value: Value::String(text),
        media_offsets: Vec::new(),
        has_native_file: false,
    }
}

pub(in crate::inference::http::responses) fn parse_tool_output(
    call_id: &str,
    value: &Value,
    explicit_is_error: Option<bool>,
) -> Result<ParsedContent, String> {
    match value {
        Value::String(text) => Ok(scalar_tool_result(
            call_id,
            text.clone(),
            explicit_is_error,
            None,
        )),
        Value::Null => Ok(scalar_tool_result(
            call_id,
            String::new(),
            Some(explicit_is_error.unwrap_or(false)),
            None,
        )),
        Value::Object(obj) => {
            let obj_err = obj.get("is_error").and_then(Value::as_bool);
            let cache_control = obj.get("cache_control").filter(|v| !v.is_null()).cloned();
            if let Some(inner) = obj
                .get("content")
                .filter(|_| obj_err.is_some() && obj.len() <= 2)
            {
                return parse_tool_output(call_id, inner, explicit_is_error.or(obj_err));
            }
            Ok(scalar_tool_result(
                call_id,
                value_to_string(value),
                explicit_is_error.or(obj_err),
                cache_control,
            ))
        }
        Value::Array(parts) => {
            let mut text = String::new();
            let mut images: Vec<(ImageSource, Option<usize>)> = Vec::new();
            let mut native_parts = Vec::with_capacity(parts.len());
            let mut part_is_error = false;
            let mut cache_control = None;
            let mut has_native_file = false;
            let push_line = |dst: &mut String, s: &str| {
                if !s.is_empty() {
                    if !dst.is_empty() {
                        dst.push('\n');
                    }
                    dst.push_str(s);
                }
            };
            for part in parts {
                match part {
                    Value::String(s) => {
                        native_parts.push(json!({ "type": "input_text", "text": s }));
                        push_line(&mut text, s);
                    }
                    Value::Object(obj) => {
                        if obj.get("is_error").and_then(Value::as_bool) == Some(true) {
                            part_is_error = true;
                        }
                        match parse_object_part(obj, true)? {
                            ParsedPart::Text {
                                text: s,
                                cache_control: mark,
                                ..
                            } => {
                                if let Some(mark) = mark {
                                    cache_control = Some(mark);
                                }
                                native_parts.push(json!({ "type": "input_text", "text": s }));
                                push_line(&mut text, &s);
                            }
                            ParsedPart::Media { source, detail } => {
                                if let Some(mark) =
                                    obj.get("cache_control").filter(|v| !v.is_null())
                                {
                                    cache_control = Some(mark.clone());
                                }
                                let part_idx = native_parts.len();
                                if source.is_video() {
                                    native_parts.push(json!({
                                        "type": "input_text",
                                        "text": OMITTED_VIDEO_NOTICE,
                                    }));
                                    images.push((source, None));
                                } else {
                                    let mut wire = json!({
                                        "type": "input_image",
                                        "image_url": source.to_url_string(),
                                    });
                                    if let Some(d) = detail {
                                        wire["detail"] = d;
                                    }
                                    native_parts.push(wire);
                                    images.push((source, Some(part_idx)));
                                }
                            }
                            ParsedPart::NativeFile { wire_part } => {
                                has_native_file = true;
                                native_parts.push(wire_part);
                            }
                        }
                    }
                    Value::Null => {}
                    other => {
                        let raw = other.to_string();
                        native_parts.push(json!({ "type": "input_text", "text": raw }));
                        push_line(&mut text, &raw);
                    }
                }
            }
            let is_error = explicit_is_error
                .unwrap_or_else(|| part_is_error || text.trim_start().starts_with("error:"));
            let mut blocks = Vec::with_capacity(1 + images.len());
            blocks.push(ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text,
                is_error,
                cache_control,
                provider_metadata: None,
            });
            let mut media_offsets = Vec::new();
            for (source, maybe_part_idx) in images {
                let block_idx = blocks.len();
                blocks.push(ContentBlock::Image { source });
                if let Some(part_idx) = maybe_part_idx {
                    media_offsets.push((block_idx, part_idx));
                }
            }
            Ok(ParsedContent {
                blocks,
                native_value: Value::Array(native_parts),
                media_offsets,
                has_native_file,
            })
        }
        other => Ok(scalar_tool_result(
            call_id,
            value_to_string(other),
            explicit_is_error,
            None,
        )),
    }
}

pub(in crate::inference::http) fn tool_output_value_to_blocks(
    call_id: &str,
    value: &Value,
    explicit_is_error: Option<bool>,
) -> Result<Vec<ContentBlock>, String> {
    let parsed = parse_tool_output(call_id, value, explicit_is_error)?;
    if parsed.has_native_file {
        return Err(
            "Native Responses file reference is not supported in Messages tool_result".into(),
        );
    }
    Ok(parsed.blocks)
}

pub(super) fn image_source_from_value(value: &Value) -> Result<Option<ImageSource>, String> {
    match value.get("type").and_then(Value::as_str) {
        Some("base64") => {
            let media_type = value
                .get("media_type")
                .and_then(Value::as_str)
                .ok_or_else(|| "base64 image input missing media_type".to_string())?;
            let data = value
                .get("data")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "base64 image input missing data".to_string())?;
            Ok(Some(ImageSource::normalized_base64(media_type, data)))
        }
        Some("url") => Ok(value
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ImageSource::from_url_or_data_uri)),
        _ => Ok(None),
    }
}
