//! Detection of Gemini HTTP 400 errors caused specifically by unsupported `thinkingConfig` fields.

fn normalize_field_segment(segment: &str) -> String {
    segment
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_thinking_child_field(segment: &str) -> bool {
    matches!(
        segment,
        "thinkinglevel" | "thinkingbudget" | "includethoughts"
    )
}

fn normalized_request_segments(field: &str) -> Vec<String> {
    let raw = field.trim().trim_matches(|c| matches!(c, '\'' | '"'));
    if raw.is_empty() {
        return Vec::new();
    }
    let mut segments: Vec<String> = raw
        .split('.')
        .map(normalize_field_segment)
        .filter(|s| !s.is_empty())
        .collect();
    if matches!(
        segments.first().map(String::as_str),
        Some("request" | "generatecontentrequest")
    ) {
        segments.remove(0);
    }
    segments
}

fn is_generation_thinking_path(field: &str, allow_bare_child: bool) -> bool {
    let segments = normalized_request_segments(field);
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match segs.as_slice() {
        ["generationconfig", "thinkingconfig"] | ["thinkingconfig"] => true,
        ["generationconfig", "thinkingconfig", child] | ["thinkingconfig", child] => {
            is_thinking_child_field(child)
        }
        [child] if allow_bare_child => is_thinking_child_field(child),
        _ => false,
    }
}

fn extract_quoted_tokens(text: &str, quote: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(quote) {
        rest = &rest[start + quote.len_utf8()..];
        let Some(end) = rest.find(quote) else {
            break;
        };
        out.push(&rest[..end]);
        rest = &rest[end + quote.len_utf8()..];
    }
    out
}

fn is_plain_thinking_field_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("invalid value at")
        && extract_quoted_tokens(message, '\'')
            .into_iter()
            .chain(extract_quoted_tokens(message, '"'))
            .any(|tok| is_generation_thinking_path(tok, false))
    {
        return true;
    }
    if lower.contains("unknown name") {
        let single_quoted = extract_quoted_tokens(message, '\'');
        let double_quoted = extract_quoted_tokens(message, '"');
        if !single_quoted.is_empty() {
            let parent_is_thinking = single_quoted.iter().any(|tok| {
                let segs = normalized_request_segments(tok);
                matches!(
                    segs.iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    ["generationconfig", "thinkingconfig"] | ["thinkingconfig"]
                )
            });
            let parent_is_gen_config = single_quoted.iter().any(|tok| {
                let segs = normalized_request_segments(tok);
                segs.iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                    == ["generationconfig"]
            });
            let unknown_is_thinking_config = double_quoted
                .iter()
                .any(|tok| normalize_field_segment(tok) == "thinkingconfig");
            let unknown_is_thinking_child = double_quoted
                .iter()
                .any(|tok| is_thinking_child_field(&normalize_field_segment(tok)));
            return (parent_is_thinking && unknown_is_thinking_child)
                || (parent_is_gen_config && unknown_is_thinking_config);
        }
        return double_quoted
            .iter()
            .any(|tok| normalize_field_segment(tok) == "thinkingconfig");
    }
    false
}

fn is_plain_thinking_error_message(raw_message: &str) -> bool {
    let message = raw_message.to_ascii_lowercase();
    if message.contains("tools[")
        || message.contains("functiondeclarations")
        || message.contains("function_declarations")
        || message.contains("responseschema")
        || message.contains("response_schema")
    {
        return false;
    }
    if is_plain_thinking_field_error(raw_message) {
        return true;
    }
    let mentions_thinking = [
        "thinking level",
        "thinkinglevel",
        "thinking_level",
        "thinking budget",
        "thinkingbudget",
        "thinking_budget",
        "thinkingconfig",
        "thinking_config",
        "thinking mode",
        "thinking is not",
        "includethoughts",
        "include_thoughts",
    ]
    .iter()
    .any(|needle| message.contains(needle));
    mentions_thinking
        && (message.contains("not supported")
            || message.contains("unsupported")
            || message.contains("not enabled")
            || message.contains("cannot be set")
            || message.contains("invalid thinking"))
}

pub(crate) fn is_unsupported_thinking_config_error(
    status: u16,
    error_text: &str,
    parsed_message: Option<&str>,
) -> bool {
    if status != 400 {
        return false;
    }
    if let Ok(body) = serde_json::from_str::<serde_json::Value>(error_text)
        && let Some(details) = body
            .pointer("/error/details")
            .and_then(serde_json::Value::as_array)
    {
        let mut saw_field_violations = false;
        for detail in details {
            if let Some(violations) = detail
                .get("fieldViolations")
                .and_then(serde_json::Value::as_array)
                .filter(|v| !v.is_empty())
            {
                saw_field_violations = true;
                if violations.iter().any(|v| {
                    let field = v.get("field").and_then(serde_json::Value::as_str);
                    if field.is_some_and(|f| is_generation_thinking_path(f, true)) {
                        return true;
                    }
                    let parent_allows_desc = match field {
                        None => true,
                        Some(f) => {
                            let segs = normalized_request_segments(f);
                            matches!(
                                segs.iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .as_slice(),
                                [] | ["generationconfig"]
                            )
                        }
                    };
                    parent_allows_desc
                        && v.get("description")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(is_plain_thinking_error_message)
                }) {
                    return true;
                }
            }
        }
        if saw_field_violations {
            return false;
        }
    }
    is_plain_thinking_error_message(parsed_message.unwrap_or(error_text))
}
