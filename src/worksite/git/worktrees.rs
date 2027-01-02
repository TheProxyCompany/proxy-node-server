use super::*;

#[derive(Debug, Clone)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub detached: bool,
}

pub fn list_worktrees(project_root: &Path) -> Result<Vec<WorktreeEntry>, String> {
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
    let registered = list_worktrees(project_root)?
        .iter()
        .any(|tree| same_path(&tree.path, worktree_path));
    if registered {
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
    } else {
        git_quiet(project_root, &["worktree", "prune", "--expire", "now"]);
        if worktree_path.exists() {
            std::fs::remove_dir_all(worktree_path)
                .map_err(|error| format!("remove {}: {error}", worktree_path.display()))?;
        }
    }
    if let Some(parent) = worktree_path.parent()
        && parent != project_root
    {
        let _ = std::fs::remove_dir_all(parent);
    }
    Ok(())
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

pub fn free_disk_gb(path: &Path) -> Option<f64> {
    let output = Command::new("df")
        .arg("-Pk")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let available_kb: f64 = stdout
        .lines()
        .nth(1)?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    Some(available_kb / (1024.0 * 1024.0))
}
