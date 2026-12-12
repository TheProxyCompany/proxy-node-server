use std::collections::HashSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::{Map, Value, json};

static USER_SHELL_PATH: OnceLock<Option<OsString>> = OnceLock::new();

const REQUIRED_TOOLCHAIN_BINARIES: &[&str] = &["cargo", "git", "proxy"];

fn user_shell_path() -> Option<&'static OsStr> {
    USER_SHELL_PATH
        .get_or_init(resolve_user_shell_path)
        .as_deref()
}

fn default_toolchain_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(3);
    if let Some(home) = home.filter(|h| !h.as_os_str().is_empty()) {
        for rel in [".cargo/bin", ".local/bin"] {
            let candidate = home.join(rel);
            if candidate.is_dir() {
                dirs.push(candidate);
            }
        }
    }
    let homebrew = PathBuf::from("/opt/homebrew/bin");
    if homebrew.is_dir() {
        dirs.push(homebrew);
    }
    dirs
}

pub fn effective_subprocess_path() -> Option<OsString> {
    let merged = merge_path_values(
        env::var_os("PATH"),
        user_shell_path().map(OsStr::to_os_string),
    );
    let dirs = default_toolchain_dirs(resolved_home_dir().as_deref());
    prepend_dirs_to_path(&dirs, merged.as_deref())
}

pub fn seat_path() -> Option<String> {
    effective_subprocess_path().map(|path| path.to_string_lossy().into_owned())
}

pub fn toolchain_diagnostics() -> Value {
    let home = resolved_home_dir();
    let path_str = seat_path().unwrap_or_default();
    let path = OsStr::new(&path_str);
    let prepended_dirs: Vec<String> = default_toolchain_dirs(home.as_deref())
        .into_iter()
        .map(|dir| dir.to_string_lossy().into_owned())
        .collect();
    let mut resolved = Map::new();
    let mut missing = Vec::<String>::new();
    for &binary in REQUIRED_TOOLCHAIN_BINARIES {
        match find_executable_in_path(binary, path) {
            Some(found) => {
                resolved.insert(
                    binary.to_string(),
                    Value::String(found.to_string_lossy().into_owned()),
                );
            }
            None => {
                resolved.insert(binary.to_string(), Value::Null);
                missing.push(binary.to_string());
            }
        }
    }
    json!({
        "ok": missing.is_empty(),
        "path": path_str,
        "prepended_dirs": prepended_dirs,
        "resolved": resolved,
        "missing": missing,
    })
}

fn find_executable_in_path(binary: &str, path: &OsStr) -> Option<PathBuf> {
    for dir in env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_user_shell_path() -> Option<OsString> {
    let output = match Command::new("/bin/zsh")
        .args(["-lc", r#"printf %s "$PATH""#])
        .output()
    {
        Ok(output) => output,
        Err(err) => {
            tracing::warn!(error = %err, "Failed to resolve user shell PATH");
            return None;
        }
    };

    if !output.status.success() {
        tracing::warn!(
            status = output.status.code().unwrap_or(-1),
            stderr = %String::from_utf8_lossy(&output.stderr).trim(),
            "User shell PATH resolution failed"
        );
        return None;
    }

    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        return None;
    }

    Some(OsString::from(path))
}

fn merge_path_values(current: Option<OsString>, shell: Option<OsString>) -> Option<OsString> {
    let fallback = current.clone().or(shell.clone());
    let mut merged = Vec::<PathBuf>::new();
    let mut seen = HashSet::<PathBuf>::new();

    for value in [current, shell].into_iter().flatten() {
        for entry in env::split_paths(&value) {
            if seen.insert(entry.clone()) {
                merged.push(entry);
            }
        }
    }

    if merged.is_empty() {
        return None;
    }

    match env::join_paths(merged) {
        Ok(path) if !path.is_empty() => Some(path),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(error = %err, "Failed to join subprocess PATH entries");
            fallback
        }
    }
}

fn resolved_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
}

fn prepend_dirs_to_path(prepend: &[PathBuf], existing: Option<&OsStr>) -> Option<OsString> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for dir in prepend {
        if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
            entries.push(dir.clone());
        }
    }
    if let Some(raw) = existing {
        for dir in env::split_paths(raw) {
            if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
                entries.push(dir);
            }
        }
    }
    if entries.is_empty() {
        return None;
    }
    env::join_paths(entries).ok()
}
