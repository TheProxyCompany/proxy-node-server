use serde_json::{Value, json};

use crate::inference::{ContentBlock, ImageSource, Role, Tool, ToolChoice};

pub(crate) fn tool_output_value_to_blocks(
    call_id: &str,
    value: &Value,
    explicit_is_error: Option<bool>,
) -> Result<Vec<ContentBlock>, String> {
    match value {
        Value::String(text) => {
            let is_error =
                explicit_is_error.unwrap_or_else(|| text.trim_start().starts_with("error:"));
            Ok(vec![ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text.clone(),
                is_error,
                cache_control: None,
                provider_metadata: None,
            }])
        }
        Value::Array(parts) => {
            let mut text = String::new();
            let mut images = Vec::new();
            let mut part_is_error = false;
            let mut cache_control = None;
            for part in parts {
                match part {
                    Value::String(s) => {
                        if !s.is_empty() {
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            text.push_str(s);
                        }
                    }
                    Value::Object(obj) => {
                        if let Some(mark) = obj.get("cache_control").filter(|v| !v.is_null()) {
                            cache_control = Some(mark.clone());
                        }
                        if obj.get("is_error").and_then(Value::as_bool) == Some(true) {
                            part_is_error = true;
                        }
                        match obj.get("type").and_then(Value::as_str) {
                            Some("text" | "input_text" | "output_text" | "refusal") => {
                                let key = if obj["type"] == "refusal" {
                                    "refusal"
                                } else {
                                    "text"
                                };
                                let s = obj.get(key).and_then(Value::as_str).unwrap_or_default();
                                if !s.is_empty() {
                                    if !text.is_empty() {
                                        text.push('\n');
                                    }
                                    text.push_str(s);
                                }
                            }
                            Some(
                                "image" | "input_image" | "image_url" | "video" | "input_video"
                                | "video_url",
                            ) => {
                                if let Some(source) = obj.get("source") {
                                    if let Some(img) = image_source_from_value(source)? {
                                        images.push(ContentBlock::Image { source: img });
                                    }
                                } else if let Some(media_url) = obj
                                    .get("image_url")
                                    .and_then(Value::as_str)
                                    .or_else(|| {
                                        obj.get("image_url")
                                            .and_then(Value::as_object)
                                            .and_then(|inner| inner.get("url"))
                                            .and_then(Value::as_str)
                                    })
                                    .or_else(|| obj.get("video_url").and_then(Value::as_str))
                                    .or_else(|| {
                                        obj.get("video_url")
                                            .and_then(Value::as_object)
                                            .and_then(|inner| inner.get("url"))
                                            .and_then(Value::as_str)
                                    })
                                    .or_else(|| obj.get("url").and_then(Value::as_str))
                                {
                                    images.push(ContentBlock::Image {
                                        source: ImageSource::from_url_or_data_uri(media_url),
                                    });
                                }
                            }
                            _ => {
                                let raw = Value::Object(obj.clone()).to_string();
                                if !text.is_empty() {
                                    text.push('\n');
                                }
                                text.push_str(&raw);
                            }
                        }
                    }
                    other if !other.is_null() => {
                        let raw = other.to_string();
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&raw);
                    }
                    _ => {}
                }
            }
            let is_error = explicit_is_error
                .unwrap_or_else(|| part_is_error || text.trim_start().starts_with("error:"));
            let mut blocks = vec![ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text,
                is_error,
                cache_control,
                provider_metadata: None,
            }];
            blocks.extend(images);
            Ok(blocks)
        }
        Value::Object(obj) => {
            let obj_err = obj.get("is_error").and_then(Value::as_bool);
            let cache_control = obj.get("cache_control").filter(|v| !v.is_null()).cloned();
            if let Some(inner) = obj
                .get("content")
                .filter(|_| obj_err.is_some() && obj.len() <= 2)
            {
                return tool_output_value_to_blocks(call_id, inner, explicit_is_error.or(obj_err));
            }
            let text = value_to_string(value);
            let is_error = explicit_is_error
                .or(obj_err)
                .unwrap_or_else(|| text.trim_start().starts_with("error:"));
            Ok(vec![ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text,
                is_error,
                cache_control,
                provider_metadata: None,
            }])
        }
        Value::Null => Ok(vec![ContentBlock::ToolResult {
            tool_use_id: call_id.to_string(),
            content: String::new(),
            is_error: explicit_is_error.unwrap_or(false),
            cache_control: None,
            provider_metadata: None,
        }]),
        other => {
            let text = value_to_string(other);
            let is_error =
                explicit_is_error.unwrap_or_else(|| text.trim_start().starts_with("error:"));
            Ok(vec![ContentBlock::ToolResult {
                tool_use_id: call_id.to_string(),
                content: text,
                is_error,
                cache_control: None,
                provider_metadata: None,
            }])
        }
    }
}

pub(crate) fn response_content_to_blocks(content: &Value) -> Result<Vec<ContentBlock>, String> {
    match content {
        Value::String(text) => {
            if text.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![ContentBlock::Text {
                    text: text.clone(),
                    cache_control: None,
                }])
            }
        }
        Value::Array(parts) => {
            let mut blocks = Vec::new();
            for part in parts {
                let Some(part_type) = part.get("type").and_then(Value::as_str) else {
                    continue;
                };
                match part_type {
                    "text" | "input_text" | "output_text" | "refusal" => {
                        let text = part
                            .get(if part_type == "refusal" {
                                "refusal"
                            } else {
                                "text"
                            })
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        if !text.is_empty() {
                            blocks.push(ContentBlock::Text {
                                text,
                                cache_control: part
                                    .get("cache_control")
                                    .filter(|v| !v.is_null())
                                    .cloned(),
                            });
                        }
                    }
                    "image" | "input_image" | "image_url" | "video" | "input_video"
                    | "video_url" => {
                        if let Some(source) = part.get("source") {
                            if let Some(block) = image_source_from_value(source)? {
                                blocks.push(ContentBlock::Image { source: block });
                            }
                        } else if let Some(media_url) = part
                            .get("image_url")
                            .and_then(Value::as_str)
                            .or_else(|| {
                                part.get("image_url")
                                    .and_then(Value::as_object)
                                    .and_then(|obj| obj.get("url"))
                                    .and_then(Value::as_str)
                            })
                            .or_else(|| part.get("video_url").and_then(Value::as_str))
                            .or_else(|| {
                                part.get("video_url")
                                    .and_then(Value::as_object)
                                    .and_then(|obj| obj.get("url"))
                                    .and_then(Value::as_str)
                            })
                        {
                            blocks.push(ContentBlock::Image {
                                source: ImageSource::from_url_or_data_uri(media_url),
                            });
                        }
                    }
                    _ => {}
                }
            }
            Ok(blocks)
        }
        Value::Null => Ok(Vec::new()),
        other => Ok(vec![ContentBlock::Text {
            text: other.to_string(),
            cache_control: None,
        }]),
    }
}

fn image_source_from_value(value: &Value) -> Result<Option<ImageSource>, String> {
    let Some(source_type) = value.get("type").and_then(Value::as_str) else {
        return Ok(None);
    };
    match source_type {
        "base64" => {
            let media_type = value
                .get("media_type")
                .and_then(Value::as_str)
                .ok_or_else(|| "base64 image input missing media_type".to_string())?;
            let data = value
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| "base64 image input missing data".to_string())?;
            Ok(Some(ImageSource::normalized_base64(media_type, data)))
        }
        "url" => Ok(value
            .get("url")
            .and_then(Value::as_str)
            .map(ImageSource::from_url_or_data_uri)),
        _ => Ok(None),
    }
}

pub(crate) fn tool_call_to_block(tool_call: &Value) -> Result<Option<ContentBlock>, String> {
    let Some(function) = tool_call.get("function").or(Some(tool_call)) else {
        return Ok(None);
    };
    let Some(name) = function.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let id = tool_call
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("tool_call")
        .to_string();
    let arguments = function
        .get("arguments")
        .map(value_to_string)
        .unwrap_or_else(|| "{}".to_string());

    Ok(Some(ContentBlock::ToolUse {
        id,
        name: name.to_string(),
        input: parse_tool_input_object(arguments.as_str()),
        provider_metadata: None,
    }))
}

fn is_hosted_tool(kind: &str) -> bool {
    matches!(
        kind,
        "web_search"
            | "web_search_preview"
            | "file_search"
            | "code_interpreter"
            | "computer_use_preview"
            | "image_generation"
            | "mcp"
    )
}

pub(crate) fn native_tool_choice(value: &Value) -> bool {
    value["type"]
        .as_str()
        .is_some_and(|kind| kind == "allowed_tools" || is_hosted_tool(kind))
}

pub(crate) fn parse_tools(tools: &[Value]) -> Result<Vec<Tool>, String> {
    let mut parsed = Vec::new();
    for tool in tools {
        let Some(object) = tool.as_object() else {
            continue;
        };
        let tool_type = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("function");
        match tool_type {
            "function" | "custom" => {}
            hosted if is_hosted_tool(hosted) => continue,
            other => return Err(format!("Unsupported Responses tool type '{other}'")),
        }
        let fn_obj = object
            .get("function")
            .and_then(Value::as_object)
            .unwrap_or(object);
        let name = fn_obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "Function tool is missing name".to_string())?;
        let parameters = fn_obj.get("parameters").cloned().unwrap_or_else(|| {
            if tool_type == "custom" {
                json!({"type":"object", "properties":{"input":{"type":"string"}}, "required":["input"]})
            } else {
                json!({ "type": "object", "properties": {} })
            }
        });
        parsed.push(Tool {
            name: name.to_string(),
            description: fn_obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_string(),
            input_schema: parameters,
        });
    }
    Ok(parsed)
}

pub(crate) fn parse_tool_choice(value: &Value) -> Result<ToolChoice, String> {
    match value {
        Value::Null => Ok(ToolChoice::Auto),
        Value::String(raw) => match raw.as_str() {
            "auto" => Ok(ToolChoice::Auto),
            "required" => Ok(ToolChoice::Required),
            "none" => Ok(ToolChoice::None),
            other => Err(format!("Unsupported tool_choice '{other}'.")),
        },
        Value::Object(object) => {
            let name = object
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| {
                    object
                        .get("function")
                        .and_then(Value::as_object)
                        .and_then(|function| function.get("name"))
                        .and_then(Value::as_str)
                })
                .ok_or_else(|| "tool_choice object is missing function name".to_string())?;
            Ok(ToolChoice::Tool {
                name: name.to_string(),
            })
        }
        other => Err(format!("Unsupported tool_choice payload: {other}")),
    }
}

pub(crate) fn parse_role(role: &str) -> Result<Role, String> {
    match role.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(Role::User),
        "assistant" => Ok(Role::Assistant),
        "system" | "developer" => Ok(Role::System),
        other => Err(format!("Unsupported role '{other}'.")),
    }
}

fn parse_json_string(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

pub(crate) fn parse_tool_input_object(raw: &str) -> Value {
    match parse_json_string(raw) {
        Value::Object(map) => Value::Object(map),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                json!({})
            } else if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                Value::Object(map)
            } else {
                json!({})
            }
        }
        _ => json!({}),
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub(crate) fn normalize_reasoning_effort(value: &str) -> Result<Option<String>, String> {
    let normalized = value.trim().to_lowercase();
    match normalized.as_str() {
        "adaptive" | "auto" | "dynamic" => Ok(Some("adaptive".to_string())),
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" => Ok(Some(normalized)),
        _ => Err(format!(
            "Invalid reasoning effort '{value}'. Expected one of [\"adaptive\", \"high\", \"low\", \"medium\", \"minimal\", \"xhigh\", \"max\"]."
        )),
    }
}
