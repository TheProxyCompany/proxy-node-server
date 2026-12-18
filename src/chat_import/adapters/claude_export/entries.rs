use std::fs;
use std::path::{Path, PathBuf};

fn filename(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
}

fn is_directory(path: &Path) -> bool {
    filename(path).eq_ignore_ascii_case("projects")
}

pub(super) fn entry_label(path: &Path) -> String {
    let file = filename(path);
    if path.parent().is_some_and(is_directory) {
        format!("projects/{file}")
    } else {
        file.to_owned()
    }
}

pub(super) fn is_entry(name: &str) -> bool {
    if name.starts_with("__MACOSX/") || name.contains("/__MACOSX/") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let child = lower
        .strip_prefix("projects/")
        .or_else(|| lower.rsplit_once("/projects/").map(|(_, path)| path));
    lower.rsplit('/').next() == Some("projects.json")
        || child.is_some_and(|file| {
            !file.contains('/') && !file.starts_with('.') && file.ends_with(".json")
        })
}

pub(super) fn export_files_in(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut parents = vec![dir.to_owned()];
    let mut files = Vec::new();
    while let Some(parent) = parents.pop() {
        let project_files = is_directory(&parent);
        let error = |err| format!("reading directory {}: {err}", parent.display());
        let entries = fs::read_dir(&parent).map_err(error)?;
        for entry in entries {
            let path = entry.map_err(error)?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            let metadata =
                || fs::metadata(&path).map_err(|err| format!("reading {}: {err}", path.display()));
            if !project_files && lower == "projects" {
                if metadata()?.is_dir() {
                    parents.push(path);
                }
                continue;
            }
            let order = if project_files && !name.starts_with('.') && lower.ends_with(".json") {
                1
            } else if parent != dir {
                continue;
            } else if matches!(lower.as_str(), "conversations.json" | "projects.json") {
                0
            } else if lower.strip_suffix(".zip").is_some_and(|stem| {
                let mut parts = stem.splitn(2, '-');
                matches!(parts.next(), Some("conversations" | "projects"))
                    && parts.next().is_none_or(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
            }) {
                2
            } else {
                continue;
            };
            if metadata()?.is_file() {
                files.push((order, path));
            }
        }
    }
    files.sort_unstable();
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

pub(super) fn is_export_name(name: &str) -> bool {
    if name.starts_with("__MACOSX/") || name.contains("/__MACOSX/") {
        return false;
    }
    name.rsplit('/')
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case("conversations.json"))
        || is_entry(name)
}
