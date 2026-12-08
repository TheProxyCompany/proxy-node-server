//! Portable tilde-home normalization (`$HOME` <-> `~`) and `$PATH` composition.
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde_json::Value;

pub fn trim_trailing_slashes(path: &str) -> &str {
    if path.is_empty() {
        return "";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

pub fn home_dir() -> Option<PathBuf> {
    let raw = std::env::home_dir()?;
    let text = raw.to_string_lossy();
    let trimmed = trim_trailing_slashes(text.trim());
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

pub fn to_portable(path: &Path) -> String {
    to_portable_with(path, home_dir().as_deref())
}

pub fn to_portable_with(path: &Path, home: Option<&Path>) -> String {
    let Some(home) = home.filter(|h| !h.as_os_str().is_empty() && *h != Path::new("/")) else {
        return path.to_string_lossy().into_owned();
    };
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Ok(rest) => format!("~/{}", rest.to_string_lossy()),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

pub fn collapse_str(path: &str) -> String {
    collapse_str_with(path, home_dir().as_deref())
}

pub fn collapse_str_with(path: &str, home: Option<&Path>) -> String {
    if path.is_empty() {
        return String::new();
    }
    let trimmed = trim_trailing_slashes(path);
    if trimmed == "~" || trimmed.starts_with("~/") {
        return trimmed.to_owned();
    }
    let Some(home_str) = home
        .and_then(Path::to_str)
        .map(trim_trailing_slashes)
        .filter(|h| !h.is_empty() && *h != "/")
    else {
        return trimmed.to_owned();
    };
    if trimmed == home_str {
        return "~".to_owned();
    }
    if let Some(rest) = trimmed
        .strip_prefix(home_str)
        .and_then(|s| s.strip_prefix('/'))
    {
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return "~".to_owned();
        }
        return format!("~/{rest}");
    }
    trimmed.to_owned()
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with(raw, home_dir().as_deref())
}

pub fn expand_tilde_path(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(raw) => expand_tilde(raw),
        None => path.to_path_buf(),
    }
}

pub fn expand_tilde_with(raw: &str, home: Option<&Path>) -> PathBuf {
    let trimmed = trim_trailing_slashes(raw);
    let Some(home_raw) = home.and_then(Path::to_str) else {
        return PathBuf::from(raw);
    };
    let home_str = trim_trailing_slashes(home_raw.trim());
    if home_str.is_empty() {
        return PathBuf::from(raw);
    }
    let home_path = Path::new(home_str);
    if trimmed == "~" {
        return home_path.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return home_path.to_path_buf();
        }
        return home_path.join(rest);
    }
    PathBuf::from(raw)
}

pub fn expand_tilde_str(path: &str) -> String {
    expand_tilde_str_with(path, home_dir().as_deref())
}

pub fn expand_tilde_str_with(path: &str, home: Option<&Path>) -> String {
    if path.is_empty() {
        return String::new();
    }
    let trimmed = trim_trailing_slashes(path);
    if trimmed == "~" || trimmed.starts_with("~/") {
        return expand_tilde_with(trimmed, home)
            .to_string_lossy()
            .into_owned();
    }
    trimmed.to_owned()
}

fn ends_with_escaped_whitespace(before: &str) -> bool {
    let Some(prefix) = before
        .strip_suffix('n')
        .or_else(|| before.strip_suffix('r'))
        .or_else(|| before.strip_suffix('t'))
    else {
        return false;
    };
    let backslashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
    backslashes % 2 == 1
}

fn is_left_boundary(before: &str) -> bool {
    if ends_with_escaped_whitespace(before) {
        return true;
    }
    match before.chars().next_back() {
        None => true,
        Some(ch) => {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '"' | '\'' | '`' | '(' | '[' | '{' | '<' | '=' | ':' | ',' | ';' | '|'
                )
        }
    }
}

fn is_right_standalone_boundary(rest: &str) -> bool {
    if rest.is_empty()
        || rest.starts_with("\\\"")
        || rest.starts_with("\\n")
        || rest.starts_with("\\r")
        || rest.starts_with("\\t")
    {
        return true;
    }
    let mut chars = rest.chars();
    let Some(ch) = chars.next() else {
        return true;
    };
    if ch == '.' {
        return !chars
            .next()
            .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_' || next == '-');
    }
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ':' | ';' | '|' | '?' | '!'
        )
}

pub fn normalize_home_in_text(text: &str) -> Cow<'_, str> {
    normalize_home_in_text_with(text, home_dir().as_deref())
}

pub fn normalize_home_in_text_with<'a>(text: &'a str, home: Option<&Path>) -> Cow<'a, str> {
    normalize_home_with_yaml_span(text, home, 0)
}

pub fn normalize_home_in_value(value: &mut Value) {
    normalize_home_in_value_with(value, home_dir().as_deref());
}

pub fn normalize_home_in_value_with(value: &mut Value, home: Option<&Path>) {
    match value {
        Value::String(text) => {
            if let Cow::Owned(normalized) = normalize_home_in_text_with(text, home) {
                *text = normalized;
            }
        }
        Value::Array(items) => {
            for item in items {
                normalize_home_in_value_with(item, home);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                normalize_home_in_value_with(val, home);
            }
        }
        _ => {}
    }
}

pub fn normalize_home_in_yaml_value(value: &mut serde_yaml::Value) -> bool {
    normalize_home_in_yaml_value_with(value, home_dir().as_deref())
}

pub fn normalize_home_in_yaml_value_with(
    value: &mut serde_yaml::Value,
    home: Option<&Path>,
) -> bool {
    match value {
        serde_yaml::Value::String(text) => {
            if let Cow::Owned(normalized) = normalize_home_in_text_with(text, home) {
                *text = normalized;
                return true;
            }
            false
        }
        serde_yaml::Value::Sequence(items) => {
            let mut changed = false;
            for item in items {
                changed |= normalize_home_in_yaml_value_with(item, home);
            }
            changed
        }
        serde_yaml::Value::Mapping(map) => {
            let mut changed = false;
            for val in map.values_mut() {
                changed |= normalize_home_in_yaml_value_with(val, home);
            }
            changed
        }
        serde_yaml::Value::Tagged(tagged) => {
            normalize_home_in_yaml_value_with(&mut tagged.value, home)
        }
        _ => false,
    }
}

fn yaml_frontmatter_end(text: &str) -> usize {
    let bom = if text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let Some(first_nl) = text[bom..].find('\n') else {
        return 0;
    };
    let first_line = text[bom..bom + first_nl].trim_end_matches('\r');
    if first_line.trim() != "---" {
        return 0;
    }
    let mut pos = bom + first_nl + 1;
    while pos < text.len() {
        let line_end = text[pos..].find('\n').map_or(text.len(), |rel| pos + rel);
        let line = text[pos..line_end].trim_end_matches('\r');
        if line.trim() == "---" {
            return pos;
        }
        pos = if line_end < text.len() {
            line_end + 1
        } else {
            text.len()
        };
    }
    0
}

/// Scan `yaml_text` with `unsafe_libyaml`'s real YAML 1.2 tokenizer and return the exact
/// UTF-8 byte spans `(start, end)` of every `YAML_PLAIN_SCALAR_STYLE` scalar whose entire
/// decoded value equals `home_str`. Those are the exact tokens that would become YAML `null`
/// (`~`) unless emitted as `'~'`.
fn plain_yaml_exact_home_spans(yaml_text: &str, home_str: &str) -> Vec<(usize, usize)> {
    use std::mem::MaybeUninit;
    use unsafe_libyaml::{
        YAML_NO_TOKEN, YAML_PLAIN_SCALAR_STYLE, YAML_SCALAR_TOKEN, YAML_STREAM_END_TOKEN,
        yaml_parser_delete, yaml_parser_initialize, yaml_parser_scan, yaml_parser_set_input_string,
        yaml_parser_t, yaml_token_delete, yaml_token_t,
    };

    let bom = if yaml_text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let slice = &yaml_text.as_bytes()[bom..];
    if slice.is_empty() {
        return Vec::new();
    }

    let mut spans = Vec::new();
    unsafe {
        let mut parser = MaybeUninit::<yaml_parser_t>::zeroed();
        let parser_ptr = parser.as_mut_ptr();
        if !yaml_parser_initialize(parser_ptr).ok {
            return spans;
        }
        yaml_parser_set_input_string(parser_ptr, slice.as_ptr(), slice.len() as u64);

        loop {
            let mut token = MaybeUninit::<yaml_token_t>::zeroed();
            let token_ptr = token.as_mut_ptr();
            if !yaml_parser_scan(parser_ptr, token_ptr).ok {
                yaml_token_delete(token_ptr);
                break;
            }
            let token_ref = &*token_ptr;
            let token_type = token_ref.type_;
            if token_type == YAML_SCALAR_TOKEN {
                let scalar = token_ref.data.scalar;
                if scalar.style == YAML_PLAIN_SCALAR_STYLE && !scalar.value.is_null() {
                    let decoded = std::slice::from_raw_parts(scalar.value, scalar.length as usize);
                    if decoded == home_str.as_bytes() {
                        let start = bom + token_ref.start_mark.index as usize;
                        let end = bom + token_ref.end_mark.index as usize;
                        if yaml_text.get(start..end) == Some(home_str) {
                            spans.push((start, end));
                        }
                    }
                }
            }
            yaml_token_delete(token_ptr);
            if token_type == YAML_STREAM_END_TOKEN || token_type == YAML_NO_TOKEN {
                break;
            }
        }
        yaml_parser_delete(parser_ptr);
    }
    spans.sort_unstable();
    spans.dedup();
    spans
}

fn normalize_home_with_yaml_span<'a>(
    text: &'a str,
    home: Option<&Path>,
    yaml_end: usize,
) -> Cow<'a, str> {
    let Some(home_raw) = home.and_then(Path::to_str) else {
        return Cow::Borrowed(text);
    };
    let home_str = trim_trailing_slashes(home_raw.trim());
    if home_str.is_empty()
        || home_str == "/"
        || !home_str.starts_with('/')
        || !text.contains(home_str)
    {
        return Cow::Borrowed(text);
    }

    let plain_spans = if yaml_end > 0 {
        plain_yaml_exact_home_spans(&text[..yaml_end], home_str)
    } else {
        Vec::new()
    };

    let mut out: Option<String> = None;
    let mut copied_until = 0usize;
    let mut search_from = 0usize;

    while let Some(rel) = text[search_from..].find(home_str) {
        let start = search_from + rel;
        let end = start + home_str.len();
        let before = &text[..start];
        let rest = &text[end..];
        let is_subpath = rest.starts_with('/');
        let valid_right = is_subpath || is_right_standalone_boundary(rest);

        if is_left_boundary(before) && valid_right {
            let replacement = if !is_subpath && plain_spans.binary_search(&(start, end)).is_ok() {
                "'~'"
            } else if !is_subpath
                && text != home_str
                && !(['\'', '"']
                    .into_iter()
                    .any(|q| before.ends_with(q) && rest.starts_with(q)))
            {
                "~/"
            } else {
                "~"
            };
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + 8));
            buf.push_str(&text[copied_until..start]);
            buf.push_str(replacement);
            copied_until = end;
            search_from = end;
        } else {
            search_from = start + 1;
            while search_from < text.len() && !text.is_char_boundary(search_from) {
                search_from += 1;
            }
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[copied_until..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

/// Normalize `$HOME` in an authored portable file using pure source-preserving token
/// replacement: every comment, blank line, block scalar, anchor/alias, multi-line plain
/// scalar, and Markdown code indent outside matched `$HOME` tokens stays byte-for-byte
/// untouched, while standalone `YAML_PLAIN_SCALAR_STYLE` scalars equal to `$HOME` are
/// emitted as `'~'` so they never parse as YAML `null`.
pub fn normalize_portable_file_content<'a>(path: &Path, text: &'a str) -> Cow<'a, str> {
    normalize_portable_file_content_with(path, text, home_dir().as_deref())
}

pub fn normalize_portable_file_content_with<'a>(
    path: &Path,
    text: &'a str,
    home: Option<&Path>,
) -> Cow<'a, str> {
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or("");
    let yaml_end = match ext {
        "yaml" | "yml" => text.len(),
        "md" => yaml_frontmatter_end(text),
        _ => 0,
    };
    normalize_home_with_yaml_span(text, home, yaml_end)
}

pub fn is_portable_text_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| matches!(ext, "yaml" | "yml" | "md" | "json"))
}

pub fn prepend_dirs_to_path(
    skill_bin_dirs: &[PathBuf],
    existing_path: Option<&OsStr>,
) -> Option<OsString> {
    let mut merged: Vec<PathBuf> = Vec::new();
    for dir in skill_bin_dirs {
        if !dir.as_os_str().is_empty() && !merged.iter().any(|seen| seen == dir) {
            merged.push(dir.clone());
        }
    }
    if let Some(existing) = existing_path {
        for dir in std::env::split_paths(existing) {
            if !dir.as_os_str().is_empty() && !merged.iter().any(|seen| seen == &dir) {
                merged.push(dir);
            }
        }
    }
    if merged.is_empty() {
        return existing_path.map(OsStr::to_os_string);
    }
    if let Ok(joined) = std::env::join_paths(&merged) {
        return Some(joined);
    }
    let filtered: Vec<PathBuf> = merged
        .into_iter()
        .filter(|dir| std::env::join_paths([dir.as_path()]).is_ok())
        .collect();
    std::env::join_paths(filtered).ok()
}

/// Expand `~/` (and standalone path `~`) inside portable prompts/configs at runtime.
pub fn expand_home_in_text_with<'a>(text: &'a str, home: Option<&Path>) -> Cow<'a, str> {
    let Some(home) = home
        .and_then(Path::to_str)
        .map(trim_trailing_slashes)
        .filter(|h| h.starts_with('/') && *h != "/")
    else {
        return Cow::Borrowed(text);
    };
    let mut out = None;
    let mut copied = 0;
    for (index, _) in text.match_indices('~') {
        let before = &text[..index];
        let rest = &text[index + 1..];
        let bare_path = text == "~"
            || (before.ends_with(['=', '"', '\'', '`']) && is_right_standalone_boundary(rest));
        if is_left_boundary(before) && (rest.starts_with('/') || bare_path) {
            let buffer = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buffer.push_str(&text[copied..index]);
            buffer.push_str(home);
            copied = index + 1;
        }
    }
    match out {
        Some(mut buffer) => {
            buffer.push_str(&text[copied..]);
            Cow::Owned(buffer)
        }
        None => Cow::Borrowed(text),
    }
}

pub fn expand_home_in_text(text: &str) -> String {
    expand_home_in_text_with(text, home_dir().as_deref()).into_owned()
}
