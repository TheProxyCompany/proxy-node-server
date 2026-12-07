use super::*;

#[derive(Debug, Clone)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub detached: bool,
}

pub fn list_worktrees(project_root: &Path) -> Result<Vec<WorktreeEntry>, String> {
    let repo = worktrunk::git::Repository::at(project_root)
        .map_err(|e| format!("open repository {}: {e}", project_root.display()))?;
    let infos = repo
        .list_worktrees()
        .map_err(|e| format!("list worktrees: {e}"))?;
    Ok(infos
        .iter()
        .map(|info| WorktreeEntry {
            path: info.path.clone(),
            head: info.head.clone(),
            branch: info.branch.clone(),
            detached: info.detached,
        })
        .collect())
}

pub fn remove_worktree(project_root: &Path, worktree_path: &Path) -> Result<(), String> {
    git_quiet(worktree_path, &["fsmonitor--daemon", "stop"]);
    let repo = worktrunk::git::Repository::at(project_root)
        .map_err(|e| format!("open repository {}: {e}", project_root.display()))?;
    repo.remove_worktree(worktree_path, true)
        .map_err(|e| format!("remove worktree {}: {e}", worktree_path.display()))?;
    if let Some(parent) = worktree_path.parent()
        && parent != project_root
    {
        let _ = std::fs::remove_dir_all(parent);
    }
    Ok(())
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
