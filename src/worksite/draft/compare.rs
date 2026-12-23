use super::*;
use std::io::Read;

pub(super) fn try_present(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("inspect {}: {e}", path.display())),
    }
}

pub(super) fn inspect_file(path: &Path) -> Result<(), String> {
    match entry(path) {
        Entry::File(_) => std::fs::File::open(path)
            .map(drop)
            .map_err(|e| format!("read {}: {e}", path.display())),
        Entry::Opaque => Err(format!("cannot inspect {}", path.display())),
        _ => Ok(()),
    }
}

pub(crate) enum Entry {
    Absent,
    File(u64),
    Link(PathBuf),
    Opaque,
}

pub(crate) fn entry(path: &Path) -> Entry {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Entry::Absent,
        Err(_) => return Entry::Opaque,
    };
    if meta.file_type().is_symlink() {
        return match std::fs::read_link(path) {
            Ok(target) => Entry::Link(target),
            Err(_) => Entry::Opaque,
        };
    }
    if meta.is_file() {
        Entry::File(meta.len())
    } else {
        Entry::Opaque
    }
}

#[derive(PartialEq)]
pub(crate) enum Same {
    Yes,
    No,
    Unknown,
}

pub(crate) fn compare(left: &Path, right: &Path) -> Same {
    match (entry(left), entry(right)) {
        (Entry::Opaque, _) | (_, Entry::Opaque) => Same::Unknown,
        (Entry::Absent, Entry::Absent) => Same::Yes,
        (Entry::Link(left), Entry::Link(right)) => {
            if left == right {
                Same::Yes
            } else {
                Same::No
            }
        }
        (Entry::File(left_len), Entry::File(right_len)) => {
            if left_len != right_len {
                Same::No
            } else {
                same_bytes(left, right)
            }
        }
        _ => Same::No,
    }
}

pub(crate) fn same_bytes(left: &Path, right: &Path) -> Same {
    let (Ok(mut left), Ok(mut right)) = (std::fs::File::open(left), std::fs::File::open(right))
    else {
        return Same::Unknown;
    };
    let mut left_buffer = [0u8; 64 * 1024];
    let mut right_buffer = [0u8; 64 * 1024];
    loop {
        let Ok(read) = left.read(&mut left_buffer) else {
            return Same::Unknown;
        };
        if read == 0 {
            return match right.read(&mut right_buffer) {
                Ok(0) => Same::Yes,
                Ok(_) => Same::No,
                Err(_) => Same::Unknown,
            };
        }
        let mut filled = 0;
        while filled < read {
            match right.read(&mut right_buffer[filled..read]) {
                Ok(0) => return Same::No,
                Ok(count) => filled += count,
                Err(_) => return Same::Unknown,
            }
        }
        if left_buffer[..read] != right_buffer[..read] {
            return Same::No;
        }
    }
}

const COUNT_LIMIT: u64 = 16 * 1024 * 1024;

pub(crate) fn read_lines(path: &Path) -> Option<Vec<String>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > COUNT_LIMIT {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.iter().take(8192).any(|byte| *byte == 0) {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    Some(text.lines().map(str::to_string).collect())
}

pub(crate) fn line_count(path: &Path) -> i64 {
    read_lines(path).map_or(0, |lines| lines.len() as i64)
}

pub(crate) fn counts(before: &[String], after: &[String]) -> (i64, i64) {
    let head = before
        .iter()
        .zip(after.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let before = &before[head..];
    let after = &after[head..];
    let tail = before
        .iter()
        .rev()
        .zip(after.iter().rev())
        .take_while(|(left, right)| left == right)
        .count();
    let before = &before[..before.len() - tail];
    let after = &after[..after.len() - tail];
    let mut pool: HashMap<&str, i64> = HashMap::new();
    for line in before {
        *pool.entry(line.as_str()).or_default() += 1;
    }
    let mut additions = 0;
    for line in after {
        match pool.get_mut(line.as_str()) {
            Some(count) if *count > 0 => *count -= 1,
            _ => additions += 1,
        }
    }
    (additions, pool.values().sum())
}

pub(crate) fn descend(root: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    if !is_normal_relative_path(rel) {
        return Err(OUTSIDE);
    }
    let mut current = root.to_path_buf();
    let mut components = Path::new(rel).components().peekable();
    while let Some(component) = components.next() {
        current.push(component);
        if components.peek().is_none() {
            break;
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(OUTSIDE),
            Ok(meta) if !meta.is_dir() => return Err(OUTSIDE),
            _ => {}
        }
    }
    Ok(current)
}
