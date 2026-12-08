use crate::inference::{Tool, ToolChoice};
use serde_json::{Value, json};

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

#[derive(Debug, Clone)]
pub(crate) enum ParsedToolChoice {
    Core {
        choice: ToolChoice,
        responses_wire: Option<Value>,
    },
    Native(Value),
}

fn non_empty_field<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn validate_allowed_tool_ref(tool: &Value) -> Result<(), String> {
    let Some(object) = tool.as_object() else {
        return Err("allowed_tools entry must be an object".to_string());
    };
    let kind = non_empty_field(object, "type")
        .ok_or_else(|| "allowed_tools entry is missing 'type'".to_string())?;
    match kind {
        "function" | "custom" => {
            non_empty_field(object, "name")
                .ok_or_else(|| format!("allowed_tools '{kind}' entry is missing 'name'"))?;
            Ok(())
        }
        "mcp" => {
            non_empty_field(object, "server_label")
                .ok_or_else(|| "allowed_tools 'mcp' entry is missing 'server_label'".to_string())?;
            if let Some(name) = object.get("name").filter(|v| !v.is_null())
                && name.as_str().map(str::trim).is_none_or(str::is_empty)
            {
                return Err("allowed_tools 'mcp' entry has invalid 'name'".to_string());
            }
            Ok(())
        }
        hosted if is_hosted_tool(hosted) => Ok(()),
        other => Err(format!("Unsupported allowed_tools entry type '{other}'")),
    }
}

pub(crate) fn parse_responses_tool_choice(value: &Value) -> Result<ParsedToolChoice, String> {
    match value {
        Value::Null => Ok(ParsedToolChoice::Core {
            choice: ToolChoice::Auto,
            responses_wire: None,
        }),
        Value::String(raw) => {
            let choice = match raw.as_str() {
                "auto" => ToolChoice::Auto,
                "required" => ToolChoice::Required,
                "none" => ToolChoice::None,
                other => return Err(format!("Unsupported tool_choice '{other}'.")),
            };
            Ok(ParsedToolChoice::Core {
                choice,
                responses_wire: None,
            })
        }
        Value::Object(object) => {
            let kind = non_empty_field(object, "type")
                .ok_or_else(|| "tool_choice object is missing 'type'".to_string())?;
            match kind {
                "function" => {
                    let name = non_empty_field(object, "name")
                        .or_else(|| {
                            object
                                .get("function")
                                .and_then(Value::as_object)
                                .and_then(|function| non_empty_field(function, "name"))
                        })
                        .ok_or_else(|| {
                            "function tool_choice object is missing 'name'".to_string()
                        })?;
                    Ok(ParsedToolChoice::Core {
                        choice: ToolChoice::Tool {
                            name: name.to_string(),
                        },
                        responses_wire: None,
                    })
                }
                "custom" => {
                    let name = non_empty_field(object, "name")
                        .ok_or_else(|| "custom tool_choice object is missing 'name'".to_string())?;
                    Ok(ParsedToolChoice::Core {
                        choice: ToolChoice::Tool {
                            name: name.to_string(),
                        },
                        responses_wire: Some(json!({ "type": "custom", "name": name })),
                    })
                }
                "allowed_tools" => {
                    match non_empty_field(object, "mode") {
                        Some("auto" | "required") => {}
                        Some(other) => {
                            return Err(format!(
                                "Unsupported allowed_tools mode '{other}'; expected 'auto' or 'required'"
                            ));
                        }
                        None => {
                            return Err(
                                "allowed_tools tool_choice is missing required 'mode'".to_string()
                            );
                        }
                    }
                    let tools = object
                        .get("tools")
                        .and_then(Value::as_array)
                        .filter(|tools| !tools.is_empty())
                        .ok_or_else(|| {
                            "allowed_tools tool_choice requires a non-empty 'tools' array"
                                .to_string()
                        })?;
                    for tool in tools {
                        validate_allowed_tool_ref(tool)?;
                    }
                    Ok(ParsedToolChoice::Native(value.clone()))
                }
                "mcp" => {
                    non_empty_field(object, "server_label")
                        .ok_or_else(|| "mcp tool_choice is missing 'server_label'".to_string())?;
                    if let Some(name) = object.get("name").filter(|v| !v.is_null())
                        && name.as_str().map(str::trim).is_none_or(str::is_empty)
                    {
                        return Err("mcp tool_choice has invalid 'name'".to_string());
                    }
                    Ok(ParsedToolChoice::Native(value.clone()))
                }
                hosted if is_hosted_tool(hosted) => Ok(ParsedToolChoice::Native(value.clone())),
                other => Err(format!("Unsupported Responses tool_choice type '{other}'")),
            }
        }
        other => Err(format!("Unsupported tool_choice payload: {other}")),
    }
}
