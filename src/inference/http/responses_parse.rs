use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::inference::responses_wire::{ResponsesToolKind, ResponsesToolRegistry};
use crate::inference::{ContentBlock, ImageSource, OMITTED_VIDEO_NOTICE, Role, Tool, ToolChoice};
#[path = "responses/tool_output.rs"]
mod tool_output;
use tool_output::image_source_from_value;
#[path = "responses/tools.rs"]
mod tools;
pub(super) use tool_output::parse_tool_output;
pub(in crate::inference::http) use tool_output::tool_output_value_to_blocks;
pub(super) use tools::parse_tools_and_choice;
pub(super) enum ParsedPart {
    Text {
        text: String,
        cache_control: Option<Value>,
        is_refusal: bool,
    },
    Media {
        source: ImageSource,
        detail: Option<Value>,
    },
    NativeFile {
        wire_part: Value,
    },
}

pub(super) struct ParsedContent {
    pub blocks: Vec<ContentBlock>,
    pub native_value: Value,
    pub media_offsets: Vec<(usize, usize)>,
    pub has_native_file: bool,
}

pub(super) struct ParsedToolsAndChoice {
    pub core_tools: Option<Vec<Tool>>,
    pub tool_choice: Option<ToolChoice>,
    pub native_tools: Option<Vec<Value>>,
    pub native_tool_choice: Option<Value>,
    pub registry: ResponsesToolRegistry,
    pub unrepresentable_reason: Option<String>,
}

fn ensure_resolved_media(source: &ImageSource) -> Result<(), String> {
    if let ImageSource::Url { url, .. } = source {
        let trimmed = url.trim();
        if trimmed.starts_with("proxy://") {
            return Err(format!(
                "Unresolved internal content reference `{trimmed}`: backing file is missing or unreadable in the active Proxy content directory"
            ));
        }
    }
    Ok(())
}

fn extract_url_field(val: &Value) -> Result<&str, String> {
    match val {
        Value::String(s) if !s.trim().is_empty() => Ok(s.trim()),
        Value::Object(inner) => {
            if inner.get("file_id").is_some_and(|v| !v.is_null())
                && inner.get("url").is_some_and(|v| !v.is_null())
            {
                return Err("Conflicting Responses media sources".into());
            }
            inner
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Invalid Responses media source".into())
        }
        _ => Err("Invalid Responses media source".into()),
    }
}

fn parse_media_object(part_type: &str, obj: &Map<String, Value>) -> Result<ParsedPart, String> {
    let has = |k: &str| obj.get(k).is_some_and(|v| !v.is_null());
    let (has_source, has_file_id, has_image_url, has_video_url) = (
        has("source"),
        has("file_id"),
        has("image_url"),
        has("video_url"),
    );
    let has_invalid = has("url") || has("file_data") || has("file_url");
    let present = usize::from(has_source)
        + usize::from(has_file_id)
        + usize::from(has_image_url)
        + usize::from(has_video_url)
        + usize::from(has_invalid);
    if present > 1 {
        return Err("Conflicting Responses media sources".into());
    }
    if present == 0 || has_invalid {
        return Err("Invalid Responses media source".into());
    }
    let is_video_part = matches!(part_type, "video" | "input_video" | "video_url");
    if is_video_part && (has_image_url || has_file_id) {
        return Err("Invalid Responses video source".into());
    }
    if !is_video_part && has_video_url {
        return Err("Invalid Responses image source".into());
    }

    let detail = obj.get("detail").filter(|v| !v.is_null()).cloned();
    if has_file_id {
        let file_id = obj
            .get("file_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Invalid Responses file_id")?;
        let mut wire_part = json!({ "type": "input_image", "file_id": file_id });
        if let Some(d) = detail {
            wire_part["detail"] = d;
        }
        return Ok(ParsedPart::NativeFile { wire_part });
    }
    let source = if has_source {
        image_source_from_value(&obj["source"])?
            .ok_or("Invalid Responses media source")?
            .into_normalized()
    } else if has_image_url {
        ImageSource::from_url_or_data_uri(extract_url_field(&obj["image_url"])?).into_normalized()
    } else {
        let mut s = ImageSource::from_url_or_data_uri(extract_url_field(&obj["video_url"])?)
            .into_normalized();
        if !s.is_video() {
            if let ImageSource::Url {
                media_type: slot @ None,
                ..
            } = &mut s
            {
                *slot = Some("video/mp4".to_string());
            }
        }
        s
    };
    ensure_resolved_media(&source)?;
    Ok(ParsedPart::Media {
        source,
        detail: (!has_video_url).then_some(detail).flatten(),
    })
}

fn parse_file_object(obj: &Map<String, Value>) -> Result<ParsedPart, String> {
    let keys = ["file_id", "file_data", "file_url"];
    let present: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
        .collect();
    match present.len() {
        0 => return Err("Missing Responses file source".into()),
        1 => {
            let key = present[0];
            if obj[key].as_str().map(str::trim).is_none_or(str::is_empty) {
                return Err(format!("Invalid Responses {key}"));
            }
        }
        _ => return Err("Conflicting Responses file sources".into()),
    }
    let mut clean = obj.clone();
    clean.remove("cache_control");
    clean.insert("type".to_string(), json!("input_file"));
    Ok(ParsedPart::NativeFile {
        wire_part: Value::Object(clean),
    })
}

fn parse_object_part(
    obj: &Map<String, Value>,
    allow_untyped_json: bool,
) -> Result<ParsedPart, String> {
    let cache_control = obj.get("cache_control").filter(|v| !v.is_null()).cloned();
    let Some(part_type_val) = obj.get("type") else {
        if allow_untyped_json {
            return Ok(ParsedPart::Text {
                text: Value::Object(obj.clone()).to_string(),
                cache_control,
                is_refusal: false,
            });
        }
        return Err("Missing Responses content type".into());
    };
    let part_type = part_type_val
        .as_str()
        .ok_or("Invalid Responses content type")?;
    match part_type {
        "text" | "input_text" | "output_text" => Ok(ParsedPart::Text {
            text: obj
                .get("text")
                .and_then(Value::as_str)
                .ok_or("Missing Responses text")?
                .to_string(),
            cache_control,
            is_refusal: false,
        }),
        "refusal" => Ok(ParsedPart::Text {
            text: obj
                .get("refusal")
                .and_then(Value::as_str)
                .ok_or("Missing Responses refusal text")?
                .to_string(),
            cache_control: None,
            is_refusal: true,
        }),
        "image" | "input_image" | "image_url" | "video" | "input_video" | "video_url" => {
            parse_media_object(part_type, obj)
        }
        "input_file" | "file" => parse_file_object(obj),
        _ if allow_untyped_json => Ok(ParsedPart::Text {
            text: Value::Object(obj.clone()).to_string(),
            cache_control,
            is_refusal: false,
        }),
        other => Err(format!("Unsupported Responses content type '{other}'")),
    }
}

pub(super) fn parse_message_content(
    content: &Value,
    text_type: &'static str,
) -> Result<ParsedContent, String> {
    match content {
        Value::String(text) => Ok(ParsedContent {
            blocks: (!text.is_empty())
                .then(|| ContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                })
                .into_iter()
                .collect(),
            native_value: Value::String(text.clone()),
            media_offsets: Vec::new(),
            has_native_file: false,
        }),
        Value::Null => Ok(ParsedContent {
            blocks: Vec::new(),
            native_value: Value::Array(Vec::new()),
            media_offsets: Vec::new(),
            has_native_file: false,
        }),
        Value::Array(parts) => {
            let mut blocks = Vec::new();
            let mut native_parts = Vec::with_capacity(parts.len());
            let mut media_offsets = Vec::new();
            let mut has_native_file = false;
            for part in parts {
                let parsed = match part {
                    Value::String(s) => ParsedPart::Text {
                        text: s.clone(),
                        cache_control: None,
                        is_refusal: false,
                    },
                    Value::Object(obj) => parse_object_part(obj, false)?,
                    _ => return Err("Invalid Responses content part".into()),
                };
                match parsed {
                    ParsedPart::Text {
                        text,
                        cache_control,
                        is_refusal,
                    } => {
                        let wire = if is_refusal {
                            json!({ "type": "refusal", "refusal": text })
                        } else {
                            json!({ "type": text_type, "text": text })
                        };
                        native_parts.push(wire);
                        if !text.is_empty() {
                            blocks.push(ContentBlock::Text {
                                text,
                                cache_control,
                            });
                        }
                    }
                    ParsedPart::Media { source, detail } => {
                        let (block_idx, part_idx) = (blocks.len(), native_parts.len());
                        if source.is_video() {
                            native_parts
                                .push(json!({ "type": text_type, "text": OMITTED_VIDEO_NOTICE }));
                        } else {
                            let mut wire = json!({ "type": "input_image", "image_url": source.to_url_string() });
                            if let Some(d) = detail {
                                wire["detail"] = d;
                            }
                            native_parts.push(wire);
                            media_offsets.push((block_idx, part_idx));
                        }
                        blocks.push(ContentBlock::Image { source });
                    }
                    ParsedPart::NativeFile { wire_part } => {
                        has_native_file = true;
                        native_parts.push(wire_part);
                    }
                }
            }
            Ok(ParsedContent {
                blocks,
                native_value: Value::Array(native_parts),
                media_offsets,
                has_native_file,
            })
        }
        _ => Err("Expected string or array message content".into()),
    }
}

pub(super) fn parse_text_format(text: Option<&Value>) -> Result<Option<Value>, String> {
    let Some(text) = text.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let obj = text
        .as_object()
        .ok_or("Expected object for Responses text config")?;
    let Some(format) = obj.get("format").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let fmt_obj = format
        .as_object()
        .ok_or("Expected object for Responses text.format")?;
    let fmt_type = fmt_obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or("Responses text.format requires a string type")?;
    match fmt_type {
        "text" | "json_object" => Ok(Some(json!({ "type": fmt_type }))),
        "json_schema" => {
            let spec = fmt_obj
                .get("json_schema")
                .and_then(Value::as_object)
                .unwrap_or(fmt_obj);
            let name = spec
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Responses json_schema format requires a non-empty name")?;
            let schema = spec
                .get("schema")
                .filter(|v| v.is_object())
                .ok_or("Responses json_schema format requires an object schema")?;
            let mut normalized = Map::new();
            normalized.insert("type".to_string(), json!("json_schema"));
            normalized.insert("name".to_string(), json!(name));
            normalized.insert("schema".to_string(), schema.clone());
            if let Some(strict) = spec.get("strict").filter(|v| !v.is_null()) {
                normalized.insert(
                    "strict".to_string(),
                    json!(
                        strict
                            .as_bool()
                            .ok_or("Responses json_schema strict must be a boolean")?
                    ),
                );
            }
            if let Some(desc) = spec.get("description").filter(|v| !v.is_null()) {
                normalized.insert(
                    "description".to_string(),
                    json!(
                        desc.as_str()
                            .ok_or("Responses json_schema description must be a string")?
                    ),
                );
            }
            Ok(Some(Value::Object(normalized)))
        }
        other => Err(format!("Unsupported Responses text.format type '{other}'")),
    }
}

pub(super) fn parse_role(role: &str) -> Result<Role, String> {
    match role.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(Role::User),
        "assistant" => Ok(Role::Assistant),
        "system" | "developer" => Ok(Role::System),
        other => Err(format!("Unsupported role '{other}'.")),
    }
}

pub(super) fn parse_tool_input_object(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(Value::String(s)) => match serde_json::from_str::<Value>(s.trim()) {
            Ok(Value::Object(map)) => Value::Object(map),
            _ => json!({}),
        },
        _ => json!({}),
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub(super) fn normalize_reasoning_effort(value: &str) -> Result<Option<String>, String> {
    let normalized = value.trim().to_lowercase();
    match normalized.as_str() {
        "adaptive" | "auto" | "dynamic" => Ok(Some("adaptive".to_string())),
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra" => {
            Ok(Some(normalized))
        }
        _ => Err(format!(
            "Invalid reasoning effort '{value}'. Expected one of [\"adaptive\", \"high\", \"low\", \"medium\", \"minimal\", \"xhigh\", \"max\", \"ultra\"]."
        )),
    }
}
