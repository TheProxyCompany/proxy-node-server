//! Pre-publish OPSEC lint gate for Proxy Pages (`link` and `public` bundles).
//!
//! Refuses bundles that leak internal Tailscale/LAN addresses, private hostnames,
//! AWS account/secret paths, or internal financial/tax identifiers. Bundles
//! published as `Visibility::Draft` are exempt so local drafting still works.
//!
//! Host applications can register extra org-specific markers via
//! [`set_extra_denylist`] (`DenylistRule`) or the `PROXY_OPSEC_DENYLIST`
//! environment variable (comma- or newline-separated entries, each at least 4
//! characters). Both sources are loaded once per scan rather than per line.

mod financial;
mod network;

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::RwLock;

use crate::pages::{PAGE_ERROR_FILE, PAGE_MANIFEST_FILE};

const MAX_VIOLATIONS: usize = 24;
const MAX_SNIPPET_CHARS: usize = 80;
const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "avif", "woff", "woff2", "ttf", "otf",
    "eot", "mp4", "mov", "webm", "mp3", "wav", "ogg", "m4a", "pdf", "zip", "gz", "tar", "wasm",
    "bin",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenylistKind {
    /// Bounded literal token match (`[A-Za-z0-9_]` word boundaries).
    Exact,
    /// Bounded hostname match (`[A-Za-z0-9.-]` host boundaries).
    HostExact,
    /// Hostname prefix followed by `[A-Za-z0-9-]+` (for example `"example-host-"`).
    HostPrefix,
    /// Secret or config path prefix followed by `[A-Za-z0-9/_.-]+` (for example `"acme/prod/"`).
    PathPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenylistRule {
    pub category: &'static str,
    pub pattern: String,
    pub kind: DenylistKind,
}

impl DenylistRule {
    pub fn exact(category: &'static str, pattern: impl Into<String>) -> Self {
        Self {
            category,
            pattern: pattern.into(),
            kind: DenylistKind::Exact,
        }
    }

    pub fn host_exact(pattern: impl Into<String>) -> Self {
        Self {
            category: "internal_fleet_host",
            pattern: pattern.into(),
            kind: DenylistKind::HostExact,
        }
    }

    pub fn host_prefix(pattern: impl Into<String>) -> Self {
        Self {
            category: "internal_fleet_host",
            pattern: pattern.into(),
            kind: DenylistKind::HostPrefix,
        }
    }

    pub fn path_prefix(category: &'static str, pattern: impl Into<String>) -> Self {
        Self {
            category,
            pattern: pattern.into(),
            kind: DenylistKind::PathPrefix,
        }
    }
}

impl From<&str> for DenylistRule {
    fn from(raw: &str) -> Self {
        Self::exact("internal_financial_or_aws", raw)
    }
}

impl From<String> for DenylistRule {
    fn from(raw: String) -> Self {
        Self::exact("internal_financial_or_aws", raw)
    }
}

static EXTRA_DENYLIST: RwLock<Vec<DenylistRule>> = RwLock::new(Vec::new());

/// Register process-wide markers refused on `link` and `public` pages in any context.
///
/// Entries are trimmed, ASCII-lowercased, deduplicated, and ignored when shorter than 4 bytes.
pub fn set_extra_denylist<I, R>(rules: I)
where
    I: IntoIterator<Item = R>,
    R: Into<DenylistRule>,
{
    let mut normalized = Vec::new();
    for rule in rules {
        push_denylist_rule(&mut normalized, rule.into());
    }
    if let Ok(mut guard) = EXTRA_DENYLIST.write() {
        *guard = normalized;
    }
}

fn push_denylist_rule(out: &mut Vec<DenylistRule>, mut rule: DenylistRule) {
    rule.pattern = rule.pattern.trim().to_ascii_lowercase();
    if rule.pattern.len() >= 4
        && !out.iter().any(|existing| {
            existing.category == rule.category
                && existing.kind == rule.kind
                && existing.pattern == rule.pattern
        })
    {
        out.push(rule);
    }
}

fn active_denylist() -> Vec<DenylistRule> {
    let mut out = EXTRA_DENYLIST
        .read()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    if let Ok(raw) = std::env::var(financial::ENV_DENYLIST_VAR) {
        for entry in raw.split([',', '\n']) {
            let trimmed = entry.trim();
            let rule = if trimmed.ends_with('/') {
                DenylistRule::path_prefix("internal_financial_or_aws", trimmed)
            } else if trimmed.ends_with('-') {
                DenylistRule::host_prefix(trimmed)
            } else {
                DenylistRule::exact("internal_financial_or_aws", trimmed)
            };
            push_denylist_rule(&mut out, rule);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsecViolation {
    pub category: &'static str,
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpsecReport {
    pub violations: Vec<OpsecViolation>,
}

impl OpsecReport {
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

impl fmt::Display for OpsecReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.violations.len();
        write!(
            f,
            "OPSEC lint refused public/link page ({count} finding{}): ",
            if count == 1 { "" } else { "s" }
        )?;
        for (idx, item) in self.violations.iter().take(6).enumerate() {
            if idx > 0 {
                write!(f, "; ")?;
            }
            write!(
                f,
                "[{}] {}:{} ({})",
                item.category, item.file, item.line, item.snippet
            )?;
        }
        if count > 6 {
            write!(f, "; +{} more", count - 6)?;
        }
        write!(
            f,
            ". Remove internal infrastructure/financial details or publish with --visibility draft."
        )
    }
}

/// Scan a staged or live page directory before making it reachable via `link` or `public`.
pub fn check_bundle(dir: &Path) -> Result<(), String> {
    let report = scan_bundle(dir)?;
    if report.is_clean() {
        Ok(())
    } else {
        Err(report.to_string())
    }
}

/// Scan a single file's bytes (used by the public HTTP router as defense-in-depth).
pub fn check_file_bytes(relative_path: &str, bytes: &[u8]) -> Result<(), String> {
    let denylist = active_denylist();
    let mut violations = Vec::new();
    scan_file_bytes(relative_path, bytes, &denylist, &mut violations);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(OpsecReport { violations }.to_string())
    }
}

pub fn scan_bundle(dir: &Path) -> Result<OpsecReport, String> {
    let denylist = active_denylist();
    let mut violations = Vec::new();
    walk_bundle(dir, dir, &denylist, &mut violations)?;
    Ok(OpsecReport { violations })
}

fn walk_bundle(
    root: &Path,
    dir: &Path,
    denylist: &[DenylistRule],
    out: &mut Vec<OpsecViolation>,
) -> Result<(), String> {
    if out.len() >= MAX_VIOLATIONS {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|err| format!("opsec scan could not read {}: {err}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("opsec scan read error in {}: {err}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        if out.len() >= MAX_VIOLATIONS {
            break;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("opsec scan stat failed on {}: {err}", path.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_bundle(root, &path, denylist, out)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if matches!(rel.as_str(), PAGE_MANIFEST_FILE | PAGE_ERROR_FILE) || is_binary_extension(&rel)
        {
            continue;
        }
        let bytes =
            fs::read(&path).map_err(|err| format!("opsec scan could not read {rel}: {err}"))?;
        scan_file_bytes(&rel, &bytes, denylist, out);
    }
    Ok(())
}

fn scan_file_bytes(
    relative_path: &str,
    bytes: &[u8],
    denylist: &[DenylistRule],
    out: &mut Vec<OpsecViolation>,
) {
    if is_binary_extension(relative_path) || bytes.contains(&0) {
        return;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut prev_treasury = false;
    let mut prev_dollar = false;
    for (idx, raw_line) in text.lines().enumerate() {
        if out.len() >= MAX_VIOLATIONS {
            break;
        }
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let lower = line.to_ascii_lowercase();
        scan_denylist(relative_path, line_no, line, &lower, denylist, out);
        network::scan_ipv4_addresses(relative_path, line_no, line, out);
        network::scan_tailscale_ipv6(relative_path, line_no, line, &lower, out);
        network::scan_tailnet_hosts(relative_path, line_no, line, &lower, out);
        financial::scan_financial_and_aws(
            relative_path,
            line_no,
            line,
            &lower,
            prev_treasury,
            prev_dollar,
            out,
        );
        prev_treasury = financial::has_treasury_keyword(&lower);
        prev_dollar = financial::find_dollar_figure(line).is_some();
    }
}

fn scan_denylist(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    denylist: &[DenylistRule],
    out: &mut Vec<OpsecViolation>,
) {
    let bytes = lower.as_bytes();
    for rule in denylist {
        match rule.kind {
            DenylistKind::Exact => {
                find_bounded(lower, &rule.pattern, is_word_char, |start, end| {
                    push_violation(out, rule.category, file, line_no, line, start, end);
                });
            }
            DenylistKind::HostExact => {
                find_bounded(lower, &rule.pattern, is_host_char, |start, end| {
                    push_violation(out, rule.category, file, line_no, line, start, end);
                });
            }
            DenylistKind::HostPrefix => {
                let mut pos = 0;
                while let Some(rel) = lower[pos..].find(&rule.pattern) {
                    let start = pos + rel;
                    let after = start + rule.pattern.len();
                    let left_ok = start == 0 || !is_host_char(bytes[start - 1]);
                    if left_ok && after < bytes.len() && bytes[after].is_ascii_alphanumeric() {
                        let mut end = after;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-')
                        {
                            end += 1;
                        }
                        push_violation(out, rule.category, file, line_no, line, start, end);
                        pos = end;
                    } else {
                        pos = after;
                    }
                }
            }
            DenylistKind::PathPrefix => {
                let mut pos = 0;
                while let Some(rel) = lower[pos..].find(&rule.pattern) {
                    let start = pos + rel;
                    let after = start + rule.pattern.len();
                    let left_ok = start == 0 || !is_word_char(bytes[start - 1]);
                    if left_ok && after < bytes.len() && bytes[after].is_ascii_alphanumeric() {
                        let mut end = after;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric()
                                || matches!(bytes[end], b'/' | b'-' | b'_' | b'.'))
                        {
                            end += 1;
                        }
                        push_violation(out, rule.category, file, line_no, line, start, end);
                        pos = end;
                    } else {
                        pos = after;
                    }
                }
            }
        }
    }
}

fn is_binary_extension(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            BINARY_EXTENSIONS
                .iter()
                .any(|bin| bin.eq_ignore_ascii_case(ext))
        })
}

pub(super) fn push_violation(
    out: &mut Vec<OpsecViolation>,
    category: &'static str,
    file: &str,
    line_no: usize,
    line: &str,
    start: usize,
    end: usize,
) {
    if out.len() >= MAX_VIOLATIONS {
        return;
    }
    let slice = line.get(start..end).unwrap_or("").trim();
    let snippet = if slice.chars().count() > MAX_SNIPPET_CHARS {
        let truncated: String = slice.chars().take(MAX_SNIPPET_CHARS - 3).collect();
        format!("{truncated}...")
    } else {
        slice.to_string()
    };
    let already_recorded = out.iter().any(|v| {
        v.category == category && v.file == file && v.line == line_no && v.snippet == snippet
    });
    if !already_recorded {
        out.push(OpsecViolation {
            category,
            file: file.to_string(),
            line: line_no,
            snippet,
        });
    }
}

pub(super) fn find_bounded(
    lower: &str,
    needle: &str,
    is_word: fn(u8) -> bool,
    mut on_match: impl FnMut(usize, usize),
) {
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(needle) {
        let start = pos + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_word(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            on_match(start, end);
        }
        pos = end;
    }
}

pub(super) fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn has_any_word(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| {
        let mut found = false;
        find_bounded(lower, needle, is_word_char, |_, _| found = true);
        found
    })
}

pub(super) fn is_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

pub(super) fn strip_ascii_quotes(s: &str) -> &str {
    s.trim_matches(|ch: char| matches!(ch, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '<' | '>'))
}
