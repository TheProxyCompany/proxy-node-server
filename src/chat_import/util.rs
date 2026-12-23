//! Shared deterministic hashing, timestamp normalization, file traversal, and text helpers
//! for [`crate::chat_import`] adapters.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{ImportedConversation, ImportedTurn};

impl ImportedConversation {
    /// Construct an [`ImportedConversation`] from turns, deriving message counts,
    /// preview text, fallback title, and bounded timestamps automatically.
    #[allow(clippy::too_many_arguments)]
    pub fn from_turns(
        source_id: String,
        adapter_id: &str,
        raw_title: Option<&str>,
        default_title: &str,
        scope: String,
        created_at: u64,
        updated_at: u64,
        participants: Vec<String>,
        turns: Vec<ImportedTurn>,
    ) -> Self {
        let min_ts = turns
            .iter()
            .map(|t| t.timestamp)
            .filter(|&ts| ts > 0)
            .min()
            .unwrap_or(created_at);
        let max_ts = turns
            .iter()
            .map(|t| t.timestamp)
            .max()
            .unwrap_or(updated_at);
        let resolved_created = if created_at == 0 { min_ts } else { created_at };
        let resolved_updated = updated_at.max(max_ts).max(resolved_created);
        Self::from_dated_turns(
            source_id,
            adapter_id,
            raw_title,
            default_title,
            scope,
            (
                resolved_created,
                std::time::Duration::from_secs(resolved_updated),
            ),
            participants,
            turns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_dated_turns(
        source_id: String,
        adapter_id: &str,
        raw_title: Option<&str>,
        default_title: &str,
        scope: String,
        (created_at, updated_at): (u64, Duration),
        participants: Vec<String>,
        turns: Vec<ImportedTurn>,
    ) -> Self {
        Self {
            source_id,
            synthetic_source_id: false,
            import_snapshot: None,
            adapter_id: adapter_id.to_string(),
            title: fallback_title(raw_title, &turns, default_title),
            scope,
            message_count: turns.len(),
            user_message_count: turns.iter().filter(|turn| turn.role == "user").count(),
            assistant_message_count: turns.iter().filter(|turn| turn.role == "assistant").count(),
            created_at,
            updated_at: updated_at.as_secs(),
            updated_at_subsec_nanos: updated_at.subsec_nanos(),
            preview: preview_from_turns(&turns),
            participants,
            turns,
        }
    }
}

pub const SNIFF_HEAD_BYTES: usize = 16 * 1024;

/// Read up to [`SNIFF_HEAD_BYTES`] from a file for fast format detection.
pub fn read_sniff_head(path: &Path) -> Result<Vec<u8>, String> {
    if path.is_dir() {
        return Ok(Vec::new());
    }
    let file = File::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(SNIFF_HEAD_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(buf)
}

/// Collect regular files recursively up to `max_depth`, sorted deterministically.
pub fn collect_files_bounded(
    dir: &Path,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if max_depth == 0 || !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("reading directory {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for entry in entries {
        let name = entry
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if name.starts_with('.') && name != ".claude" && name != ".codex" && name != ".hermes" {
            continue;
        }
        if entry.is_dir() {
            collect_files_bounded(&entry, max_depth - 1, out)?;
        } else if entry.is_file() {
            out.push(entry);
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
thread_local! {
    static TEST_HOME_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn with_test_home_dir<T>(home: &Path, f: impl FnOnce() -> T) -> T {
    struct Guard(Option<PathBuf>);
    impl Drop for Guard {
        fn drop(&mut self) {
            let prev = self.0.take();
            TEST_HOME_DIR.with(|slot| *slot.borrow_mut() = prev);
        }
    }
    let prev = TEST_HOME_DIR.with(|slot| slot.borrow_mut().replace(home.to_path_buf()));
    let _guard = Guard(prev);
    f()
}

/// Resolve the current user's home directory from `HOME` or `USERPROFILE`.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(all(test, feature = "sqlite"))]
    if let Some(overridden) = TEST_HOME_DIR.with(|slot| slot.borrow().clone()) {
        return Some(overridden);
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Current UNIX epoch timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Deterministic 24-hex-char SHA-256 prefix for stable synthetic source IDs.
pub fn stable_hash_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut s = String::with_capacity(24);
    for b in &digest[..12] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Sanitize an arbitrary path or filename stem into a clean lowercase slug.
pub fn sanitize_slug(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Normalize heterogeneous speaker role strings into canonical `"user"`, `"assistant"`, `"tool"`, or `"system"`.
pub fn normalize_role(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" | "human" | "owner" | "person" | "self" => "user".to_string(),
        "assistant" | "model" | "ai" | "bot" | "agent" | "talk" | "claude" | "chatgpt"
        | "codex" => "assistant".to_string(),
        "tool" | "function" | "tool_result" | "echo" => "tool".to_string(),
        "system" | "developer" | "note" => "system".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "user".to_string(),
    }
}

/// Parse a JSON timestamp value (seconds, milliseconds, microseconds, float, or ISO-8601 string) into UNIX seconds.
pub fn parse_timestamp_secs(val: Option<&Value>) -> Option<u64> {
    parse_timestamp(val).map(|date| date.as_secs())
}

pub(super) fn parse_timestamp(val: Option<&Value>) -> Option<Duration> {
    let value = val?;
    match value {
        Value::String(text) => parse_date(text),
        Value::Number(number) => number
            .as_u64()
            .map(|whole| epoch_duration(whole, 0))
            .or_else(|| parse_date(&number.to_string())),
        _ => None,
    }
}

pub fn parse_timestamp_str(raw: &str) -> Option<u64> {
    parse_date(raw).map(|date| date.as_secs())
}

pub(super) fn parse_date(raw: &str) -> Option<Duration> {
    let text = raw.trim();
    if text.as_bytes().get(4) == Some(&b'-') && text.as_bytes().get(7) == Some(&b'-') {
        return parse_iso8601(text);
    }
    if let Ok(whole) = text.parse::<u64>() {
        return Some(epoch_duration(whole, 0));
    }
    decimal_epoch(text)
}

pub(super) fn epoch_duration(whole: u64, nanos: u32) -> Duration {
    let scale = if whole > 100_000_000_000_000 {
        1_000_000
    } else if whole > 100_000_000_000 {
        1_000
    } else {
        1
    };
    Duration::new(whole, nanos) / scale
}

fn decimal_epoch(text: &str) -> Option<Duration> {
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, i64::from(exponent.parse::<i32>().ok()?)),
        None => (text, 0),
    };
    let mantissa = mantissa.strip_prefix('+').unwrap_or(mantissa);
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let point = whole.len() as i64 + exponent;
    let mut units = 0u64;
    let mut nanos = 0;
    for (index, byte) in whole.bytes().chain(fraction.bytes()).enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = byte - b'0';
        if digit == 0 {
            continue;
        }
        let power = point - 1 - index as i64;
        if power >= 0 {
            let place = 10u64.checked_pow(power.try_into().ok()?)?;
            units = units.checked_add(place.checked_mul(u64::from(digit))?)?;
        } else if power >= -9 {
            nanos += u32::from(digit) * 10u32.pow((9 + power) as u32);
        }
    }
    Some(epoch_duration(units, nanos))
}

fn fractional_nanos(digits: &str) -> u32 {
    digits
        .bytes()
        .take(9)
        .zip((0..9).rev())
        .map(|(digit, place)| u32::from(digit - b'0') * 10u32.pow(place))
        .sum()
}

fn parse_iso8601(s: &str) -> Option<Duration> {
    if s.len() < 10 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if s.len() == 10 {
        return Some(Duration::from_secs((days * 86_400).max(0) as u64));
    }
    let sep = b[10];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return Some(Duration::from_secs((days * 86_400).max(0) as u64));
    }
    let rest = s.get(11..)?.trim();
    if rest.len() < 8 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
        return None;
    }
    let hour: i64 = rest.get(0..2)?.parse().ok()?;
    let min: i64 = rest.get(3..5)?.parse().ok()?;
    let sec: i64 = rest.get(6..8)?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let mut tail = rest.get(8..).unwrap_or_default().trim();
    let mut nanos = 0;
    if let Some(after_dot) = tail.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        nanos = fractional_nanos(&after_dot[..frac_len]);
        tail = after_dot.get(frac_len..).unwrap_or_default().trim();
    }
    let tz_offset_secs = parse_tz_offset_secs(tail)?;
    let epoch = days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs;
    Some(if epoch < 0 {
        Duration::ZERO
    } else {
        Duration::new(epoch as u64, nanos)
    })
}

fn parse_tz_offset_secs(tail: &str) -> Option<i64> {
    if tail.is_empty() || tail.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign = match tail.as_bytes().first()? {
        b'+' => 1_i64,
        b'-' => -1_i64,
        _ => return None,
    };
    let digits = &tail[1..];
    let pair = |text: &str| match text.as_bytes() {
        [high @ b'0'..=b'9', low @ b'0'..=b'9'] => Some(i64::from((high - b'0') * 10 + low - b'0')),
        _ => None,
    };
    let hours = pair(digits.get(..2)?)?;
    let minutes = match digits.get(2..)? {
        "" => 0,
        rest => pair(rest.strip_prefix(':').unwrap_or(rest))?,
    };
    (hours < 24 && minutes < 60).then_some(sign * (hours * 3_600 + minutes * 60))
}

/// Howard Hinnant's civil-date-to-days-since-1970-01-01 algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Best-effort file modification timestamp in UNIX seconds.
pub fn file_mtime_secs(path: &Path) -> u64 {
    file_mtime(path).as_secs()
}

pub(super) fn file_mtime(path: &Path) -> Duration {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_else(|| Duration::from_millis(unix_now_ms()))
}

/// Recursively extract plain text from nested JSON message structures.
pub fn extract_value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_string(),
        Value::Array(items) => items
            .iter()
            .map(extract_value_text)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => {
            if let Some(parts) = map.get("parts") {
                let text = extract_value_text(parts);
                if !text.is_empty() {
                    return text;
                }
            }
            for key in ["text", "content", "value", "body", "result", "output"] {
                if let Some(inner) = map.get(key) {
                    let text = extract_value_text(inner);
                    if !text.is_empty() {
                        return text;
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

/// Derive a clean human-readable conversation title from explicit title or first turn.
pub fn fallback_title(raw_title: Option<&str>, turns: &[ImportedTurn], fallback: &str) -> String {
    if let Some(t) = raw_title.map(str::trim).filter(|s| !s.is_empty()) {
        return truncate_chars(t, 120);
    }
    if let Some(first) = turns
        .iter()
        .find(|t| t.role == "user" && !t.content.trim().is_empty())
        .or_else(|| turns.iter().find(|t| !t.content.trim().is_empty()))
    {
        let single_line = first
            .content
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or(fallback);
        return truncate_chars(single_line, 96);
    }
    fallback.to_string()
}

/// Derive a compact single-line preview snippet from conversation turns.
pub fn preview_from_turns(turns: &[ImportedTurn]) -> String {
    let Some(chosen) = turns
        .iter()
        .find(|t| t.role == "user" && !t.content.trim().is_empty())
        .or_else(|| turns.iter().find(|t| !t.content.trim().is_empty()))
    else {
        return String::new();
    };
    let collapsed = chosen
        .content
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    truncate_chars(&collapsed, 160)
}

/// Truncate a string on a UTF-8 character boundary, appending `"..."` if truncated.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", taken.trim_end())
    } else {
        taken
    }
}
