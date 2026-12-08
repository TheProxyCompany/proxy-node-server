use serde_json::Value;

/// The schema keywords Gemini's function declarations accept: its OpenAPI
/// subset. Anything else in a tool's parameters (`$schema`, `$id`,
/// `exclusiveMinimum`, `additionalProperties`, ...) is a 400 "Unknown name"
/// for the whole request, so one tool written by a harness for a stricter
/// JSON Schema dialect (OpenCode's built-in tools carry draft 2020-12
/// `$schema` and `exclusiveMinimum`) took every Gemini turn down with it.
const GEMINI_SCHEMA_KEYWORDS: &[&str] = &[
    "type",
    "format",
    "title",
    "description",
    "nullable",
    "enum",
    "items",
    "properties",
    "required",
    "minItems",
    "maxItems",
    "minProperties",
    "maxProperties",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "anyOf",
    "propertyOrdering",
    "example",
    "default",
];

/// The `format` values Gemini takes; others (`uri`, `email`, `uint32`, ...)
/// are refused for their type.
const GEMINI_FORMATS: &[&str] = &["enum", "date-time", "int32", "int64", "float", "double"];

/// How deep local `$ref`s are inlined before a cycle is cut off.
const MAX_REF_DEPTH: usize = 8;

/// Rewrite a tool's JSON Schema into the subset Gemini's function
/// declarations accept. Local `$ref`s (`#/$defs/...`, `#/definitions/...`)
/// are inlined, `const` becomes a one-value `enum`, `oneOf` becomes `anyOf`,
/// a single-schema `allOf` is merged in, a numeric `exclusiveMinimum` /
/// `exclusiveMaximum` becomes `minimum` / `maximum` when that bound is not
/// already set, a `["T", "null"]` type becomes `T` with `nullable`, and
/// every other unsupported keyword is dropped. Property names are never
/// touched. Used for both the native Gemini API and OpenAI-compatible routes
/// that end at Gemini (OpenRouter, Proxy Credits, Google's compat endpoint).
pub fn sanitize_gemini_schema(schema: &mut Value) {
    let root = schema.clone();
    sanitize_node(schema, &root, 0);
}

fn resolve_local_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let pointer = reference.strip_prefix('#')?;
    root.pointer(pointer)
}

fn sanitize_node(schema: &mut Value, root: &Value, depth: usize) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    if let Some(Value::String(reference)) = obj.remove("$ref")
        && depth < MAX_REF_DEPTH
        && let Some(Value::Object(target)) = resolve_local_ref(root, &reference)
    {
        for (key, value) in target {
            obj.entry(key.clone()).or_insert_with(|| value.clone());
        }
        // The inlined target may itself carry a `$ref`.
        return sanitize_node(schema, root, depth + 1);
    }
    if let Some(Value::Array(mut parts)) = obj.remove("allOf")
        && parts.len() == 1
        && let Value::Object(part) = parts.remove(0)
    {
        for (key, value) in part {
            obj.entry(key).or_insert(value);
        }
        return sanitize_node(schema, root, depth + 1);
    }
    if let Some(constraint) = obj.remove("const") {
        obj.entry("enum")
            .or_insert_with(|| Value::Array(vec![constraint]));
    }
    if let Some(alternatives) = obj.remove("oneOf") {
        obj.entry("anyOf").or_insert(alternatives);
    }
    for (exclusive, inclusive) in [
        ("exclusiveMinimum", "minimum"),
        ("exclusiveMaximum", "maximum"),
    ] {
        if let Some(bound) = obj.remove(exclusive).filter(Value::is_number) {
            obj.entry(inclusive).or_insert(bound);
        }
    }
    if let Some(Value::Array(types)) = obj.get("type") {
        let named: Vec<Value> = types
            .iter()
            .filter(|kind| kind.as_str() != Some("null"))
            .cloned()
            .collect();
        let nullable = named.len() < types.len();
        if let [single] = named.as_slice() {
            obj.insert("type".to_string(), single.clone());
            if nullable {
                obj.insert("nullable".to_string(), Value::Bool(true));
            }
        } else {
            obj.remove("type");
            if !named.is_empty() && !obj.contains_key("anyOf") {
                let alternatives: Vec<Value> = named
                    .into_iter()
                    .filter_map(|kind| {
                        let s = kind.as_str()?;
                        if s == "array" {
                            Some(serde_json::json!({ "type": "array", "items": { "type": "string" } }))
                        } else {
                            Some(serde_json::json!({ "type": s }))
                        }
                    })
                    .collect();
                if !alternatives.is_empty() {
                    obj.insert("anyOf".to_string(), Value::Array(alternatives));
                }
            }
            if nullable {
                obj.insert("nullable".to_string(), Value::Bool(true));
            }
        }
    }
    if obj
        .get("format")
        .and_then(Value::as_str)
        .is_some_and(|format| !GEMINI_FORMATS.contains(&format))
    {
        obj.remove("format");
    }
    obj.retain(|key, _| GEMINI_SCHEMA_KEYWORDS.contains(&key.as_str()));
    if obj.get("type").and_then(Value::as_str) == Some("array") && !obj.contains_key("items") {
        obj.insert("items".to_string(), serde_json::json!({ "type": "string" }));
    }
    if let Some(Value::Object(props)) = obj.get_mut("properties") {
        for value in props.values_mut() {
            sanitize_node(value, root, depth);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        sanitize_node(items, root, depth);
    }
    if let Some(Value::Array(alternatives)) = obj.get_mut("anyOf") {
        for value in alternatives {
            sanitize_node(value, root, depth);
        }
    }
}
