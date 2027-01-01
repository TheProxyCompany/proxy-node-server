use super::*;

#[derive(Debug, Clone)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub detached: bool,
}

pub fn list_worktrees(project_root: &Path) -> Result<Vec<WorktreeEntry>, String> {
    super::super::access::check_root(project_root, "git")?;
    let output = git_output(project_root, &["worktree", "list", "--porcelain", "-z"])?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let mut trees = Vec::new();
    for record in std::str::from_utf8(&output.stdout)
        .map_err(|e| e.to_string())?
        .split("\0\0")
        .filter(|r| !r.is_empty())
    {
        let mut fields = record.split('\0');
        let path = fields
            .next()
            .and_then(|line| line.strip_prefix("worktree "))
            .ok_or("invalid worktree registry")?;
        let mut tree = WorktreeEntry {
            path: path.into(),
            head: String::new(),
            branch: None,
            detached: false,
        };
        for field in fields {
            if let Some(head) = field.strip_prefix("HEAD ") {
                tree.head = head.into();
            }
            if let Some(branch) = field.strip_prefix("branch refs/heads/") {
                tree.branch = Some(branch.into());
            }
            tree.detached |= field == "detached";
        }
        trees.push(tree);
    }
    Ok(trees)
}

pub fn remove_worktree(project_root: &Path, worktree_path: &Path) -> Result<(), String> {
    git_quiet(worktree_path, &["fsmonitor--daemon", "stop"]);
    git(
        project_root,
        &[
            "worktree",
            "remove",
            "--force",
            "--",
            worktree_path.to_str().ok_or("invalid worktree path")?,
        ],
    )?;
    if let Some(parent) = worktree_path.parent()
        && parent != project_root
    {
        let _ = std::fs::remove_dir_all(parent);
    }
    Ok(())
}

pub fn free_disk_gb(path: &Path) -> Option<f64> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::uninit();
    if unsafe { libc::statvfs(name.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    Some(stats.f_bavail as f64 * stats.f_frsize as f64 / 1073741824.0)
}
