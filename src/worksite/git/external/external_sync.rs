use super::*;

#[derive(Debug)]
struct RetiredFileBackup {
    relative: String,
    backup: Option<PathBuf>,
}

fn restore_retired_files(
    submodule: &Path,
    backups: &[RetiredFileBackup],
) -> Result<(), WorktreeLifecycleError> {
    for entry in backups {
        let destination = submodule.join(&entry.relative);
        match &entry.backup {
            Some(backup) => {
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent).map_err(|error| {
                        WorktreeLifecycleError::unavailable(format!(
                            "Could not recreate {}: {error}",
                            parent.display()
                        ))
                    })?;
                }
                std::fs::copy(backup, &destination).map_err(|error| {
                    WorktreeLifecycleError::unavailable(format!(
                        "Could not restore {}: {error}. The backup remains at {}.",
                        destination.display(),
                        backup.display()
                    ))
                })?;
                if let Ok(metadata) = std::fs::metadata(backup) {
                    let _ = std::fs::set_permissions(&destination, metadata.permissions());
                }
            }
            None => match std::fs::remove_file(&destination) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(WorktreeLifecycleError::unavailable(format!(
                        "Could not restore the local deletion of {}: {error}",
                        destination.display()
                    )));
                }
            },
        }
    }
    Ok(())
}

fn try_sync_retired_files(
    repo: &worktrunk::git::Repository,
    submodule: &Path,
    branch: &str,
    target: &str,
) -> Result<Option<usize>, WorktreeLifecycleError> {
    if !run_wt_ok(repo, submodule, &["diff", "--cached", "--quiet", "--"])? {
        return Ok(None);
    }
    if !run_wt_raw(
        repo,
        submodule,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?
    .is_empty()
    {
        return Ok(None);
    }
    let files = nul_paths(&run_wt_raw(
        repo,
        submodule,
        &["diff", "--name-only", "-z", "--"],
    )?);
    if files.is_empty() || files.iter().any(|path| !safe_relative_file(path)) {
        return Ok(None);
    }
    for file in &files {
        if !run_wt_ok(
            repo,
            submodule,
            &["ls-files", "--error-unmatch", "--", file],
        )? || run_wt_ok(
            repo,
            submodule,
            &["cat-file", "-e", &format!("{target}:{file}")],
        )? {
            return Ok(None);
        }
        let source = submodule.join(file);
        if source.exists() && !source.is_file() {
            return Ok(None);
        }
    }

    let old_head = run_wt(repo, submodule, &["rev-parse", "HEAD"])?;
    let backup_root = std::env::temp_dir().join(format!(
        "proxy-worktree-sync-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&backup_root).map_err(|error| {
        WorktreeLifecycleError::unavailable(format!(
            "Could not create a temporary sync backup: {error}"
        ))
    })?;
    let mut backups = Vec::new();
    for file in &files {
        let source = submodule.join(file);
        let backup = if source.is_file() {
            let backup = backup_root.join(file);
            if let Some(parent) = backup.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    WorktreeLifecycleError::unavailable(format!(
                        "Could not prepare {}: {error}",
                        parent.display()
                    ))
                })?;
            }
            std::fs::copy(&source, &backup).map_err(|error| {
                WorktreeLifecycleError::unavailable(format!(
                    "Could not protect {}: {error}",
                    source.display()
                ))
            })?;
            if let Ok(metadata) = std::fs::metadata(&source) {
                let _ = std::fs::set_permissions(&backup, metadata.permissions());
            }
            Some(backup)
        } else {
            None
        };
        backups.push(RetiredFileBackup {
            relative: file.clone(),
            backup,
        });
    }

    let file_refs = files.iter().map(String::as_str).collect::<Vec<_>>();
    let mut restore_args = vec!["restore", "--worktree", "--source=HEAD", "--"];
    restore_args.extend(file_refs.iter().copied());
    run_wt(repo, submodule, &restore_args)?;

    let checkout = run_wt(repo, submodule, &["checkout", "-B", branch, target]);
    if let Err(error) = checkout {
        restore_retired_files(submodule, &backups)?;
        return Err(error);
    }

    let ignored = files.iter().try_fold(true, |all_ignored, file| {
        run_wt_ok(repo, submodule, &["check-ignore", "--quiet", "--", file])
            .map(|ignored| all_ignored && ignored)
    })?;
    if !ignored {
        run_wt(repo, submodule, &["checkout", "-B", branch, &old_head])?;
        restore_retired_files(submodule, &backups)?;
        let _ = std::fs::remove_dir_all(&backup_root);
        return Ok(None);
    }

    restore_retired_files(submodule, &backups)?;
    if submodule.join(".gitmodules").is_file() {
        update_submodules(submodule, EXTERNAL_SUBMODULE_TIMEOUT, false, false, None)
            .map_err(WorktreeLifecycleError::unavailable)?;
    }
    let _ = std::fs::remove_dir_all(&backup_root);
    Ok(Some(files.len()))
}

pub fn sync_external_worktree(path: &Path) -> Result<WorktreeSyncOutcome, WorktreeLifecycleError> {
    let _guard = EXTERNAL_LIFECYCLE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let repo = open_registered_worktree(path)?;
    lifecycle_fetch(path, "main")?;

    let mut outcome = WorktreeSyncOutcome::default();
    if align_external_root(&repo, path)? {
        outcome.updated_repositories += 1;
    }

    let mut protected = Vec::new();
    for submodule_name in submodule_paths(path) {
        let submodule = path.join(&submodule_name);
        if !submodule.join(".git").exists() {
            update_submodules(
                path,
                EXTERNAL_SUBMODULE_TIMEOUT,
                false,
                true,
                Some(&submodule_name),
            )
            .map_err(WorktreeLifecycleError::unavailable)?;
            outcome.updated_repositories += 1;
            continue;
        }

        let sub_repo = worktrunk::git::Repository::at(&submodule).map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not open submodule {submodule_name}: {error}"
            ))
        })?;
        ensure_no_operation(&sub_repo, &submodule, &submodule_name)?;
        let target = run_wt(
            &repo,
            path,
            &["rev-parse", &format!("HEAD:{submodule_name}")],
        )?;
        let current = run_wt(&sub_repo, &submodule, &["rev-parse", "HEAD"])?;
        let dirty = sub_repo
            .worktree_at(&submodule)
            .dirty_files()
            .map_err(|error| {
                WorktreeLifecycleError::unavailable(format!(
                    "Could not inspect submodule {submodule_name}: {error}"
                ))
            })?;
        if current == target {
            if !dirty.is_empty() {
                protected.push(format!("{submodule_name} ({} local files)", dirty.len()));
            }
            continue;
        }

        let branch = submodule_branch(path, &submodule_name);
        lifecycle_fetch(&submodule, &branch)?;
        if !run_wt_ok(
            &sub_repo,
            &submodule,
            &["cat-file", "-e", &format!("{target}^{{commit}}")],
        )? {
            return Err(WorktreeLifecycleError::unavailable(format!(
                "The commit recorded for {submodule_name} is unavailable after fetch."
            )));
        }
        let ahead = revision_count(&sub_repo, &submodule, &format!("origin/{branch}..HEAD"))?;
        if ahead > 0 {
            protected.push(format!("{submodule_name} ({ahead} unpushed commits)"));
            continue;
        }
        if !dirty.is_empty() {
            match try_sync_retired_files(&sub_repo, &submodule, &branch, &target)? {
                Some(preserved) => {
                    outcome.updated_repositories += 1;
                    outcome.preserved_files += preserved;
                }
                None => protected.push(format!("{submodule_name} ({} local files)", dirty.len())),
            }
            continue;
        }

        run_wt(&sub_repo, &submodule, &["checkout", "-B", &branch, &target])?;
        if submodule.join(".gitmodules").is_file() {
            update_submodules(&submodule, EXTERNAL_SUBMODULE_TIMEOUT, false, false, None)
                .map_err(WorktreeLifecycleError::unavailable)?;
        }
        outcome.updated_repositories += 1;
    }

    if !protected.is_empty() {
        return Err(WorktreeLifecycleError::conflict(format!(
            "Protected local work in {}. Clean repositories were updated; save or discard that work before retrying.",
            protected.join(", ")
        )));
    }
    Ok(outcome)
}

pub fn delete_external_worktree(path: &Path) -> Result<(), WorktreeLifecycleError> {
    let _guard = EXTERNAL_LIFECYCLE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let repo = open_registered_worktree(path)?;
    let primary = repo
        .primary_worktree()
        .map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not resolve the primary worktree: {error}"
            ))
        })?
        .ok_or_else(|| {
            WorktreeLifecycleError::unavailable("The repository has no primary worktree.")
        })?;
    if same_path(&primary, path) {
        return Err(WorktreeLifecycleError::conflict(
            "The primary worktree cannot delete itself.",
        ));
    }

    lifecycle_fetch(path, "main")?;
    ensure_no_operation(&repo, path, "The worktree root")?;
    let root_changes = root_change_paths(&repo, path)?;
    let root_ahead = revision_count(&repo, path, "origin/main..HEAD")?;
    let mut protected = Vec::new();
    if !root_changes.is_empty() {
        protected.push(format!("root ({} local files)", root_changes.len()));
    }
    if root_ahead > 0 {
        protected.push(format!("root ({root_ahead} unpushed commits)"));
    }

    for submodule_name in submodule_paths(path) {
        let submodule = path.join(&submodule_name);
        if !submodule.join(".git").exists() {
            continue;
        }
        let sub_repo = worktrunk::git::Repository::at(&submodule).map_err(|error| {
            WorktreeLifecycleError::unavailable(format!(
                "Could not open submodule {submodule_name}: {error}"
            ))
        })?;
        ensure_no_operation(&sub_repo, &submodule, &submodule_name)?;
        let branch = submodule_branch(path, &submodule_name);
        lifecycle_fetch(&submodule, &branch)?;
        let dirty = sub_repo
            .worktree_at(&submodule)
            .dirty_files()
            .map_err(|error| {
                WorktreeLifecycleError::unavailable(format!(
                    "Could not inspect submodule {submodule_name}: {error}"
                ))
            })?;
        let ahead = revision_count(&sub_repo, &submodule, &format!("origin/{branch}..HEAD"))?;
        if !dirty.is_empty() {
            protected.push(format!("{submodule_name} ({} local files)", dirty.len()));
        }
        if ahead > 0 {
            protected.push(format!("{submodule_name} ({ahead} unpushed commits)"));
        }
    }
    if !protected.is_empty() {
        return Err(WorktreeLifecycleError::conflict(format!(
            "This worktree still has local work: {}.",
            protected.join(", ")
        )));
    }

    let final_health = probe(path);
    if !final_health.is_clean() {
        return Err(WorktreeLifecycleError::conflict(if final_health.probe_ok {
            format!(
                "This worktree still has local work: {}.",
                final_health.summary()
            )
        } else {
            "The worktree could not be read safely, so it was not deleted.".to_string()
        }));
    }

    git_quiet(path, &["fsmonitor--daemon", "stop"]);
    repo.remove_worktree(path, true).map_err(|error| {
        WorktreeLifecycleError::conflict(format!(
            "Worktrunk could not remove the worktree: {error}"
        ))
    })?;
    if let Some(parent) = path.parent()
        && parent != primary
    {
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}
