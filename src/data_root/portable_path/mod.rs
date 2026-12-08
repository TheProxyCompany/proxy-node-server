//! Tilde-home notation (`$HOME` <-> `~`) for portable files and replicated metadata.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde_json::Value;

pub mod core_rules;

const HOME_PARENTS: [&str; 2] = ["/Users/", "/home/"];

pub fn home_dir() -> Option<PathBuf> {
    core_rules::home_dir().or_else(|| {
        dirs::home_dir().map(|path| {
            let raw = path.to_string_lossy();
            PathBuf::from(core_rules::trim_trailing_slashes(&raw))
        })
    })
}

pub fn to_portable(path: &Path) -> String {
    core_rules::to_portable_with(path, home_dir().as_deref())
}

pub fn collapse_str(path: &str) -> String {
    core_rules::collapse_str_with(path, home_dir().as_deref())
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    core_rules::expand_tilde_with(raw, home_dir().as_deref())
}

pub fn expand_tilde_str(path: &str) -> String {
    core_rules::expand_tilde_str_with(path, home_dir().as_deref())
}

pub fn normalize_home_in_text(text: &str) -> Cow<'_, str> {
    core_rules::normalize_home_in_text_with(text, home_dir().as_deref())
}

pub fn expand_home_in_text(text: &str) -> String {
    core_rules::expand_home_in_text_with(text, home_dir().as_deref()).into_owned()
}

pub fn normalize_home_in_value(value: &mut Value) {
    core_rules::normalize_home_in_value_with(value, home_dir().as_deref());
}

pub fn normalize_home_in_yaml_value(value: &mut serde_yaml::Value) -> bool {
    core_rules::normalize_home_in_yaml_value_with(value, home_dir().as_deref())
}

pub fn normalize_portable_file_content<'a>(path: &Path, text: &'a str) -> Cow<'a, str> {
    core_rules::normalize_portable_file_content_with(path, text, home_dir().as_deref())
}

pub fn is_portable_text_path(path: &Path) -> bool {
    core_rules::is_portable_text_path(path)
}

pub fn expand(raw: &str) -> PathBuf {
    let Some(home) = home_dir() else {
        return PathBuf::from(raw);
    };
    let trimmed = core_rules::trim_trailing_slashes(raw);
    if trimmed == "~" || trimmed.starts_with("~/") {
        return core_rules::expand_tilde_with(trimmed, Some(&home));
    }
    let literal = PathBuf::from(raw);
    if literal.starts_with(&home) || literal.exists() {
        return literal;
    }
    match home_relative(raw) {
        Some("") => home,
        Some(rest) => home.join(rest),
        None => literal,
    }
}

pub fn metadata_matches(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left == right || tilde_homes(left) == tilde_homes(right),
        _ => false,
    }
}

fn home_relative(raw: &str) -> Option<&str> {
    HOME_PARENTS.iter().find_map(|parent| {
        let (name, rest) = raw.strip_prefix(parent)?.split_once('/')?;
        (!name.is_empty() && name != "Shared").then_some(rest.trim_start_matches('/'))
    })
}

fn tilde_homes(text: &str) -> Cow<'_, str> {
    if !HOME_PARENTS.iter().any(|parent| text.contains(parent)) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(quote) = rest.find('"') {
        let (head, tail) = rest.split_at(quote + 1);
        out.push_str(head);
        rest = tail;
        let value_end = tail.find('"').unwrap_or(tail.len());
        if let Some(relative) = home_relative(&tail[..value_end]) {
            out.push_str("~/");
            rest = &tail[value_end - relative.len()..];
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}
