use super::*;
const HOSTED_TOOL_TYPES: &[&str] = &[
    "web_search",
    "web_search_preview",
    "file_search",
    "code_interpreter",
    "computer_use_preview",
    "image_generation",
    "mcp",
    "local_shell",
    "shell",
    "tool_search",
];
#[derive(Clone, Debug)]
struct DeclaredHosted {
    tool_type: String,
    server_label: Option<String>,
}

fn hosted_matches(declared: &[DeclaredHosted], requested_type: &str, label: Option<&str>) -> bool {
    let web_family = |t: &str| matches!(t, "web_search" | "web_search_preview");
    declared.iter().any(|d| {
        (d.tool_type == requested_type || (web_family(&d.tool_type) && web_family(requested_type)))
            && label.is_none_or(|l| d.server_label.as_deref() == Some(l))
    })
}

fn lookup_callable(
    registry: &ResponsesToolRegistry,
    kind: Option<&str>,
    name: &str,
    namespace: Option<&str>,
    label: &str,
) -> Result<usize, String> {
    let matches: Vec<usize> = registry
        .entries()
        .iter()
        .enumerate()
        .filter(|(_, id)| {
            id.original_name == name
                && kind.is_none_or(|k| id.kind.as_str() == k)
                && namespace.is_none_or(|ns| id.namespace.as_deref() == Some(ns))
        })
        .map(|(i, _)| i)
        .collect();
    match matches.as_slice() {
        [] => Err(format!("Undeclared {label} '{name}'")),
        [only] => Ok(*only),
        _ => Err(format!("Ambiguous {label} '{name}'")),
    }
}

fn optional_trimmed_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    err: &str,
) -> Result<Option<&'a str>, String> {
    obj.get(key)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| err.to_string())
        })
        .transpose()
}

pub(in crate::inference::http::responses) fn parse_tools_and_choice(
    raw_tools: Option<&[Value]>,
    raw_choice: Option<&Value>,
) -> Result<ParsedToolsAndChoice, String> {
    let mut registry = ResponsesToolRegistry::default();
    let mut callable: Vec<Tool> = Vec::new();
    let mut hosted: Vec<DeclaredHosted> = Vec::new();
    let mut seen_scoped: HashSet<(Option<String>, String)> = HashSet::new();

    if let Some(tools) = raw_tools {
        collect_declared_tools(
            tools,
            None,
            &mut registry,
            &mut callable,
            &mut hosted,
            &mut seen_scoped,
        )?;
    }

    let native_tools = raw_tools.map(|tools| tools.iter().map(normalize_native_tool).collect());
    let mut unrepresentable_reason: Option<String> = None;
    let mut selected_indices: Option<HashSet<usize>> = None;
    let mut native_tool_choice = raw_choice.map(normalize_native_tool_choice);

    let tool_choice = match raw_choice {
        None => None,
        Some(Value::Null) => Some(ToolChoice::Auto),
        Some(Value::String(raw)) => match raw.as_str() {
            "auto" => Some(ToolChoice::Auto),
            "none" => Some(ToolChoice::None),
            "required" => {
                if callable.is_empty() {
                    if hosted.is_empty() {
                        return Err("Required tool_choice has no declared tools".into());
                    }
                    unrepresentable_reason = Some(
                        "Required tool_choice has only hosted tools and requires a native Responses route".into(),
                    );
                }
                Some(ToolChoice::Required)
            }
            other => return Err(format!("Unsupported tool_choice '{other}'.")),
        },
        Some(Value::Object(object)) => {
            let choice_type = object
                .get("type")
                .map(|v| v.as_str().ok_or("Invalid tool_choice type"))
                .transpose()?;
            match choice_type {
                None | Some("function" | "custom") => {
                    let name = object
                        .get("name")
                        .or_else(|| object.get("function").and_then(|f| f.get("name")))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or("tool_choice is missing a non-empty name")?;
                    let ns =
                        optional_trimmed_str(object, "namespace", "Invalid tool_choice namespace")?;
                    let idx = lookup_callable(&registry, choice_type, name, ns, "tool_choice")?;
                    let chosen = &registry.entries()[idx];
                    let mut nat = json!({
                        "type": chosen.kind.as_str(),
                        "name": chosen.original_name,
                    });
                    if let Some(ns) = &chosen.namespace {
                        nat["namespace"] = json!(ns);
                    }
                    native_tool_choice = Some(nat);
                    Some(ToolChoice::Tool {
                        name: chosen.provider_name.clone(),
                    })
                }
                Some("allowed_tools") => {
                    let entries = object
                        .get("tools")
                        .and_then(Value::as_array)
                        .ok_or("allowed_tools requires a tools array")?;
                    let mode = object
                        .get("mode")
                        .and_then(Value::as_str)
                        .filter(|m| matches!(*m, "auto" | "required" | "none"))
                        .ok_or("Invalid allowed_tools mode")?;
                    if mode == "required" && entries.is_empty() {
                        return Err(
                            "allowed_tools with mode 'required' requires at least one tool".into(),
                        );
                    }
                    let mut sel_callable = HashSet::new();
                    let mut sel_hosted = false;
                    for entry in entries {
                        let e_obj = entry
                            .as_object()
                            .ok_or("Expected object in allowed_tools.tools")?;
                        let e_type = e_obj
                            .get("type")
                            .and_then(Value::as_str)
                            .ok_or("Allowed tool requires a type")?;
                        match e_type {
                            "function" | "custom" => {
                                let name = e_obj
                                    .get("name")
                                    .or_else(|| e_obj.get("function").and_then(|f| f.get("name")))
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .ok_or("Allowed tool requires a name")?;
                                let ns = optional_trimmed_str(
                                    e_obj,
                                    "namespace",
                                    "Invalid tool namespace",
                                )?;
                                let idx = lookup_callable(
                                    &registry,
                                    Some(e_type),
                                    name,
                                    ns,
                                    "allowed tool",
                                )?;
                                sel_callable.insert(idx);
                            }
                            other if HOSTED_TOOL_TYPES.contains(&other) => {
                                let label = optional_trimmed_str(
                                    e_obj,
                                    "server_label",
                                    "Invalid allowed tool server_label",
                                )?;
                                if !hosted_matches(&hosted, other, label) {
                                    return Err(format!("Undeclared allowed tool '{other}'"));
                                }
                                sel_hosted = true;
                            }
                            _ => return Err("Unsupported allowed tool type".into()),
                        }
                    }
                    selected_indices = Some(sel_callable.clone());
                    if entries.is_empty() || mode == "none" {
                        Some(ToolChoice::None)
                    } else if sel_callable.is_empty() && sel_hosted {
                        unrepresentable_reason = Some(
                            "Hosted-only allowed_tools selection requires a native Responses route"
                                .into(),
                        );
                        None
                    } else {
                        Some(if mode == "required" {
                            ToolChoice::Required
                        } else {
                            ToolChoice::Auto
                        })
                    }
                }
                Some(other) if HOSTED_TOOL_TYPES.contains(&other) => {
                    let label = optional_trimmed_str(
                        object,
                        "server_label",
                        "Invalid tool_choice server_label",
                    )?;
                    if !hosted_matches(&hosted, other, label) {
                        return Err(format!("Undeclared tool_choice '{other}'"));
                    }
                    unrepresentable_reason = Some(format!(
                        "Hosted tool_choice '{other}' requires a native Responses route"
                    ));
                    None
                }
                Some(other) => return Err(format!("Unsupported tool_choice type '{other}'")),
            }
        }
        Some(other) => return Err(format!("Unsupported tool_choice payload: {other}")),
    };

    let core_tools: Vec<Tool> = callable
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| selected_indices.as_ref().is_none_or(|sel| sel.contains(idx)))
        .map(|(_, tool)| tool)
        .collect();

    Ok(ParsedToolsAndChoice {
        core_tools: (!core_tools.is_empty()).then_some(core_tools),
        tool_choice,
        native_tools,
        native_tool_choice,
        registry,
        unrepresentable_reason,
    })
}

fn collect_declared_tools(
    tools: &[Value],
    enclosing_ns: Option<&str>,
    registry: &mut ResponsesToolRegistry,
    callable: &mut Vec<Tool>,
    hosted: &mut Vec<DeclaredHosted>,
    seen_scoped: &mut HashSet<(Option<String>, String)>,
) -> Result<(), String> {
    for tool in tools {
        let object = tool.as_object().ok_or("Expected a Responses tool object")?;
        let tool_type = object
            .get("type")
            .map(|v| v.as_str().ok_or("Invalid Responses tool type"))
            .transpose()?
            .unwrap_or("function");
        match tool_type {
            "namespace" => {
                if enclosing_ns.is_some() {
                    return Err("Nested Responses namespace tool is not supported".into());
                }
                let ns_name = object
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Namespace tool is missing name")?;
                let inner = object
                    .get("tools")
                    .and_then(Value::as_array)
                    .ok_or("Namespace tool is missing tools")?;
                collect_declared_tools(
                    inner,
                    Some(ns_name),
                    registry,
                    callable,
                    hosted,
                    seen_scoped,
                )?;
            }
            other if HOSTED_TOOL_TYPES.contains(&other) => {
                hosted.push(DeclaredHosted {
                    tool_type: other.to_string(),
                    server_label: object
                        .get("server_label")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }
            "function" | "custom" => {
                let explicit_ns =
                    optional_trimmed_str(object, "namespace", "Invalid tool namespace")?;
                if let (Some(enc), Some(exp)) = (enclosing_ns, explicit_ns) {
                    if enc != exp {
                        return Err("Conflicting Responses tool namespace".into());
                    }
                }
                let namespace = explicit_ns.or(enclosing_ns);
                let fn_obj = if tool_type == "function" {
                    object
                        .get("function")
                        .and_then(Value::as_object)
                        .unwrap_or(object)
                } else {
                    object
                };
                let original_name = fn_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Tool is missing name")?;
                if !seen_scoped.insert((namespace.map(str::to_string), original_name.to_string())) {
                    return Err(format!("Duplicate Responses tool '{original_name}'"));
                }
                let strict = if tool_type == "function" {
                    fn_obj
                        .get("strict")
                        .or_else(|| object.get("strict"))
                        .filter(|v| !v.is_null())
                        .map(|v| v.as_bool().ok_or("Invalid function tool strict flag"))
                        .transpose()?
                } else {
                    None
                };
                let parameters = if tool_type == "custom" {
                    json!({
                        "type": "object",
                        "properties": { "input": { "type": "string" } },
                        "required": ["input"],
                        "additionalProperties": false,
                    })
                } else {
                    fn_obj
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }))
                };
                let kind = if tool_type == "custom" {
                    ResponsesToolKind::Custom
                } else {
                    ResponsesToolKind::Function
                };
                let provider_name = registry
                    .register(kind, namespace, original_name, strict)
                    .provider_name
                    .clone();
                let description = fn_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or(original_name)
                    .to_string();
                callable.push(Tool {
                    name: provider_name,
                    description,
                    input_schema: parameters,
                });
            }
            _ => return Err(format!("Unsupported Responses tool type '{tool_type}'")),
        }
    }
    Ok(())
}

pub(super) fn normalize_native_tool(tool: &Value) -> Value {
    let Some(object) = tool.as_object() else {
        return tool.clone();
    };
    if object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("function")
        == "function"
    {
        if let Some(inner) = object.get("function").and_then(Value::as_object) {
            let mut flat = inner.clone();
            flat.insert("type".to_string(), json!("function"));
            if let Some(ns) = object.get("namespace").filter(|v| !v.is_null()) {
                flat.entry("namespace").or_insert_with(|| ns.clone());
            }
            return Value::Object(flat);
        }
    }
    tool.clone()
}

pub(super) fn normalize_native_tool_choice(value: &Value) -> Value {
    let mut choice = value.clone();
    if let Some(fields) = choice.as_object_mut() {
        if fields
            .get("type")
            .is_none_or(|t| t == "function" || t == "custom")
        {
            fields.entry("type").or_insert(json!("function"));
            if let Some(inner) = fields.remove("function") {
                fields
                    .entry("name")
                    .or_insert_with(|| inner["name"].clone());
            }
        }
    }
    choice
}
