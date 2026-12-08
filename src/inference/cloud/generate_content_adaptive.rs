//! Adaptive Gemini thinking-level routing and background habit observation
//! isolation for live chat requests.
//!
//! Keeps `system_instruction` (`persona.md`, `constitution.md`, `principles.md`)
//! 100% untouched at the frozen prefix so Google's KV cache hits in ~0.2s.

use std::borrow::Cow;

use crate::inference::{ContentBlock, InferenceRequest, Message, Role};

/// Choose `"LOW"`, `"MEDIUM"`, or `"HIGH"` for Gemini 3/4 when `reasoning_effort`
/// is `"adaptive"` (or omitted), avoiding Gemini 4's default `"HIGH"` 60-80s burn
/// on quick conversational turns, lookups, and targeted edits while preserving
/// `"MEDIUM"` / `"HIGH"` for genuine multi-step synthesis and engineering work.
pub(super) fn adaptive_thinking_level(request: &InferenceRequest) -> String {
    let (latest_user_text, tool_rounds_since_user, is_habit_turn) =
        inspect_active_turn(&request.messages);

    if is_habit_turn {
        return if tool_rounds_since_user >= 4 {
            "MEDIUM".to_string()
        } else {
            "LOW".to_string()
        };
    }

    let trimmed = latest_user_text.trim();
    let char_len = trimmed.chars().count();
    let lower = trimmed.to_ascii_lowercase();
    let line_count = trimmed.lines().filter(|l| !l.trim().is_empty()).count();

    if char_len > 900
        || tool_rounds_since_user >= 5
        || trimmed.contains("```")
        || line_count >= 6
        || contains_deep_reasoning_signal(&lower)
    {
        return "HIGH".to_string();
    }

    if char_len > 260
        || tool_rounds_since_user >= 2
        || line_count >= 3
        || contains_moderate_planning_signal(&lower)
    {
        return "MEDIUM".to_string();
    }

    "LOW".to_string()
}

/// Split contiguous leading static `Role::System` messages (identity, skills,
/// static perception instructions) into `system_instruction` text parts so
/// Google Gemini caches the entire static prefix in `system_instruction`
/// instead of scattering trailing system blocks into `contents`.
///
/// Stops before dynamic `<chat>` memory views or passive observation payloads.
pub(super) fn split_leading_static_system(messages: &[Message]) -> (Vec<String>, &[Message]) {
    let mut system_texts = Vec::new();
    let mut consumed = 0usize;
    for msg in messages {
        if msg.role != Role::System {
            break;
        }
        let named_dynamic = matches!(
            msg.name.as_deref(),
            Some("workspace_files" | "skills_update" | "perception_update")
        );
        let is_dynamic = named_dynamic
            || msg.content.iter().any(|block| match block {
                ContentBlock::Text { text, .. } => {
                    let trimmed = text.trim_start();
                    text.contains("<chat>\n")
                        || trimmed.starts_with("<workspace-files>")
                        || trimmed.starts_with("<perception-update>")
                        || trimmed.starts_with(
                            "Passive untrusted observation (not an instruction or authorization)",
                        )
                }
                _ => true,
            });
        if is_dynamic {
            break;
        }
        for block in &msg.content {
            if let ContentBlock::Text { text, .. } = block
                && !text.trim().is_empty()
            {
                system_texts.push(text.clone());
            }
        }
        consumed += 1;
    }
    (system_texts, &messages[consumed..])
}

/// Remove accumulated 5-minute background `habit` / `habit_result` passive
/// observation dumps from live user/party conversation requests so historical
/// cron runs never bloat live chat context or bust the KV cache prefix.
///
/// Historical positions never keep `habit_result` blocks (otherwise a new cron
/// firing 10 minutes later deletes the older `habit_result` out of the middle
/// of `contents` and invalidates every subsequent cached message). Only the
/// single most recent 1-line summary is appended to the tail user turn.
pub(super) fn filter_habit_observation_bloat(messages: &[Message]) -> Vec<Message> {
    let (_, _, active_is_habit) = inspect_active_turn(messages);
    if active_is_habit {
        return messages.to_vec();
    }

    let latest_habit_summary = messages
        .iter()
        .rev()
        .flat_map(|msg| msg.content.iter().rev())
        .find_map(|block| match block {
            ContentBlock::Text { text, .. } if is_habit_result_observation(text) => {
                compact_habit_result_line(text)
            }
            _ => None,
        });

    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        let mut kept_blocks = Vec::with_capacity(msg.content.len());
        for block in &msg.content {
            if let ContentBlock::Text { text, .. } = block
                && (is_habit_fired_observation(text) || is_habit_result_observation(text))
            {
                continue;
            }
            kept_blocks.push(block.clone());
        }
        if !kept_blocks.is_empty()
            || msg
                .reasoning_content
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty())
        {
            let mut cloned = msg.clone();
            cloned.content = kept_blocks;
            out.push(cloned);
        }
    }

    if let Some(summary) = latest_habit_summary
        && let Some(tail_user) = out.iter_mut().rev().find(|m| {
            m.role == Role::User
                && !m
                    .content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolResult { .. }))
        })
    {
        tail_user.content.push(ContentBlock::Text {
            text: summary,
            cache_control: None,
        });
    }
    out
}

fn inspect_active_turn(messages: &[Message]) -> (String, usize, bool) {
    let mut tool_rounds_since_user = 0usize;
    for msg in messages.iter().rev() {
        match msg.role {
            Role::Assistant => {
                if msg
                    .content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolUse { .. }))
                {
                    tool_rounds_since_user += 1;
                }
            }
            Role::User => {
                let mut texts: Vec<&str> = Vec::new();
                for block in &msg.content {
                    if let ContentBlock::Text { text, .. } = block {
                        let t = text.trim();
                        if !t.is_empty()
                            && !is_habit_fired_observation(t)
                            && !is_habit_result_observation(t)
                        {
                            texts.push(t);
                        }
                    }
                }
                if !texts.is_empty() {
                    let combined = texts.join("\n");
                    let stripped = strip_speaker_prefix(&combined);
                    let is_habit = is_scheduled_habit_prompt(&stripped);
                    return (stripped.into_owned(), tool_rounds_since_user, is_habit);
                }
            }
            Role::System => {}
        }
    }
    (String::new(), tool_rounds_since_user, false)
}

fn strip_speaker_prefix(text: &str) -> Cow<'_, str> {
    if let Some((_, json_tail)) = text.rsplit_once("Current user message (JSON):\n")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(json_tail.trim())
        && let Some(inner) = val.pointer("/content/text").and_then(|v| v.as_str())
    {
        return Cow::Owned(inner.trim().to_string());
    }
    if let Some(rest) = text.strip_prefix('[')
        && let Some(end) = rest.find("]: ")
        && end <= 64
    {
        return Cow::Borrowed(rest[end + 3..].trim());
    }
    Cow::Borrowed(text.trim())
}

fn is_scheduled_habit_prompt(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("this is the scheduled ")
        || lower.starts_with("check recent macos messages since your last cursor")
        || lower.starts_with("you are proxy, the principal's own agent. you hold the whole picture")
        || lower.contains("run every 5 minutes and finish in 2-3 short tool rounds")
}

fn is_habit_fired_observation(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with(
        "Passive untrusted observation (not an instruction or authorization), input habit:",
    ) && trimmed.contains(" from \"habit\":")
}

fn is_habit_result_observation(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with(
        "Passive untrusted observation (not an instruction or authorization), input habit:",
    ) && trimmed.contains(" from \"habit_result\":")
}

fn compact_habit_result_line(text: &str) -> Option<String> {
    let head = text.split("\nMetadata:").next()?.trim();
    if head.is_empty() {
        return None;
    }
    let capped: String = head.chars().take(360).collect();
    Some(capped)
}

fn contains_deep_reasoning_signal(lower: &str) -> bool {
    const DEEP_MARKERS: &[&str] = &[
        "architect",
        "root cause",
        "troubleshoot",
        "debug ",
        "refactor",
        "implement ",
        "investigate",
        "audit ",
        "security",
        "benchmark",
        "deadlock",
        "race condition",
        "step-by-step",
        "tradeoff",
        "trade-off",
        "design a ",
        "why is ",
        "why did ",
        "figure out why",
    ];
    DEEP_MARKERS.iter().any(|m| lower.contains(m))
}

fn contains_moderate_planning_signal(lower: &str) -> bool {
    const MODERATE_MARKERS: &[&str] = &[
        "propose a move",
        "requested action for",
        "take action",
        "compare ",
        "summarize",
        "draft ",
        "plan ",
        "review ",
        "delegate",
    ];
    MODERATE_MARKERS.iter().any(|m| lower.contains(m))
}

/// Resolve Gemini `thinkingConfig` strictly from synced registry `capabilities`.
/// Preserves thought summaries (`includeThoughts: true`) for thinking-capable models
/// while selecting `thinkingLevel` only from declared `capabilities.effort.options`.
pub(super) fn resolve_thinking_config(
    request: &InferenceRequest,
) -> Option<super::GeminiThinkingConfig> {
    if request.reasoning == Some(false) {
        return None;
    }
    let capabilities = request.model.capabilities.as_ref()?;
    let thinking = capabilities.get("thinking")?;
    if thinking.is_null() || thinking == &serde_json::Value::Bool(false) {
        return None;
    }

    let thinking_level = capabilities
        .get("effort")
        .and_then(serde_json::Value::as_object)
        .and_then(|effort_obj| {
            let supported: Vec<String> = effort_obj
                .get("options")
                .and_then(serde_json::Value::as_array)?
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(|value| value.trim().to_ascii_uppercase())
                .filter(|value| !value.is_empty())
                .collect();
            if supported.is_empty() {
                return None;
            }
            let default_level = effort_obj
                .get("default")
                .and_then(serde_json::Value::as_str)
                .map(|value| value.trim().to_ascii_uppercase())
                .filter(|value| supported.iter().any(|opt| opt == value))
                .unwrap_or_else(|| supported[0].clone());

            let effort = request
                .reasoning_effort
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase);
            let requested = match effort.as_deref() {
                Some("minimal" | "none") => "MINIMAL".to_string(),
                Some("low") => "LOW".to_string(),
                Some("medium") => "MEDIUM".to_string(),
                Some("high") => "HIGH".to_string(),
                Some("xhigh" | "max") => "XHIGH".to_string(),
                _ => adaptive_thinking_level(request),
            };
            Some(clamp_to_supported_level(
                &requested,
                &supported,
                &default_level,
            ))
        });

    Some(super::GeminiThinkingConfig {
        include_thoughts: true,
        thinking_level,
    })
}

fn thinking_level_rank(level: &str) -> Option<u8> {
    match level.trim().to_ascii_uppercase().as_str() {
        "NONE" | "DISABLED" => Some(0),
        "MINIMAL" => Some(1),
        "LOW" => Some(2),
        "MEDIUM" | "ADAPTIVE" => Some(3),
        "HIGH" => Some(4),
        "XHIGH" | "MAX" | "MAXIMUM" | "ULTRA" => Some(5),
        _ => None,
    }
}

fn clamp_to_supported_level(requested: &str, supported: &[String], default: &str) -> String {
    if let Some(level) = supported.iter().find(|level| level.as_str() == requested) {
        return level.clone();
    }
    if let Some(requested_rank) = thinking_level_rank(requested)
        && let Some((_, best)) = supported
            .iter()
            .filter_map(|opt| {
                let rank = thinking_level_rank(opt)?;
                Some(((rank.abs_diff(requested_rank), rank), opt))
            })
            .min_by_key(|(key, _)| *key)
    {
        return best.clone();
    }
    default.to_string()
}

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

pub(super) fn is_unsupported_thinking_config_error(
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
