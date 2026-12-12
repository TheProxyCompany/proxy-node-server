use super::*;

/// Content hash of a target's definition files, or NotReady when a party
/// folder has no usable `party.yaml` yet (mid-write, or deleted).
pub(crate) enum TargetHash {
    Ready(u64),
    NotReady,
    /// The target's folder does not exist at all. Only page targets report
    /// this: for them a folder that stays gone means "unpublish".
    Missing,
}

/// Content hash of one party folder: file names plus bytes of every file.
pub(crate) fn party_hash(folder: &Path) -> TargetHash {
    let manifest_path = folder.join("party.yaml");
    let Ok(manifest) = fs::read(&manifest_path) else {
        return TargetHash::Missing;
    };
    if manifest.iter().all(u8::is_ascii_whitespace) {
        return TargetHash::NotReady;
    }
    let mut files = Vec::new();
    collect_files(folder, &mut files);
    TargetHash::Ready(hash_files(folder, &files))
}

pub(super) fn read_agent_file(path: &Path) -> std::io::Result<Vec<u8>> {
    crate::content_store::hash::read_regular_file_in_range(
        path,
        0,
        crate::content_store::MAX_CONTENT_BLOB_BYTES,
    )
}

pub(crate) fn agent_identity_hash(folder: &Path, kind: IdentityDocumentKind) -> TargetHash {
    let mut hash = DefaultHasher::new();
    if let Some(resolved) = resolve_identity_document_path(folder, kind) {
        match read_agent_file(&resolved) {
            Ok(bytes) => {
                true.hash(&mut hash);
                hash_mode(&resolved, &mut hash);
                resolved.file_name().hash(&mut hash);
                bytes.hash(&mut hash);
                return TargetHash::Ready(hash.finish());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return TargetHash::NotReady,
        }
    }
    false.hash(&mut hash);
    TargetHash::Ready(hash.finish())
}

pub(crate) fn widget_hash(folder: &Path) -> TargetHash {
    let mut files = Vec::new();
    collect_files(folder, &mut files);
    if files.is_empty() {
        return TargetHash::NotReady;
    }
    TargetHash::Ready(hash_files(folder, &files))
}

pub(crate) fn target_hash(data_root: &Path, target: &SyncTarget) -> TargetHash {
    match target {
        SyncTarget::Party(id) => party_hash(&data_root.join("parties").join(id)),
        SyncTarget::Loadout(relative) => {
            let path = data_root.join(relative);
            match read_agent_file(&path) {
                Ok(bytes) => {
                    let mut hash = DefaultHasher::new();
                    bytes.hash(&mut hash);
                    hash_mode(&path, &mut hash);
                    TargetHash::Ready(hash.finish())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => TargetHash::Missing,
                Err(_) => TargetHash::NotReady,
            }
        }
        SyncTarget::AgentIdentity { agent_id, kind } => {
            agent_identity_hash(&data_root.join("agents").join(agent_id), *kind)
        }
        SyncTarget::Agents => {
            let dir = data_root.join("agents");
            let mut files = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                for folder in entries.filter_map(|entry| entry.ok().map(|entry| entry.path())) {
                    files.extend(relative_avatar(&folder));
                    for name in ["agent.yaml", "agent.yml"] {
                        files.push(folder.join(name));
                    }
                    for (subdir, extension) in
                        [("habits", "json"), ("jobs", "json"), ("loadouts", "md")]
                    {
                        if let Ok(entries) = fs::read_dir(folder.join(subdir)) {
                            files.extend(
                                entries
                                    .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                                    .filter(|path| {
                                        let name =
                                            path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                                        !name.starts_with('.')
                                            && !(subdir == "habits" && name == "habit-status.json")
                                            && path.extension().is_some_and(|ext| ext == extension)
                                    }),
                            );
                        }
                    }
                }
                files.retain(|path| path.is_file());
                files.sort();
            }
            TargetHash::Ready(hash_agent_files(&dir, &files))
        }
        SyncTarget::Widget(id) => widget_hash(&data_root.join("widgets").join(id)),
        SyncTarget::Skillsets => {
            let dir = data_root.join("skillsets");
            let mut files = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                files.extend(
                    entries
                        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                        .filter(|path| {
                            path.is_file()
                                && !path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| n.starts_with('.'))
                                && path
                                    .extension()
                                    .and_then(|ext| ext.to_str())
                                    .is_some_and(|ext| matches!(ext, "yaml" | "yml"))
                        }),
                );
                files.sort();
            }
            TargetHash::Ready(hash_files(&dir, &files))
        }
        SyncTarget::Page(slug) => {
            match crate::pages::folder::fingerprint(&data_root.join("pages").join(slug)) {
                crate::pages::folder::Fingerprint::Ready(hash) => TargetHash::Ready(hash),
                crate::pages::folder::Fingerprint::Incomplete => TargetHash::NotReady,
                crate::pages::folder::Fingerprint::Missing => TargetHash::Missing,
            }
        }
    }
}

pub(crate) fn hash_files(base: &Path, files: &[PathBuf]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for path in files {
        path.strip_prefix(base).unwrap_or(path).hash(&mut hasher);
        fs::read(path).unwrap_or_default().hash(&mut hasher);
    }
    hasher.finish()
}

/// Every file under `dir`, recursively, in stable sorted order.
pub(crate) fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn hash_agent_files(base: &Path, files: &[PathBuf]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for path in files {
        hash_mode(path, &mut hasher);
        path.strip_prefix(base).unwrap_or(path).hash(&mut hasher);
        read_agent_file(path).ok().hash(&mut hasher);
    }
    hasher.finish()
}

fn hash_mode(path: &Path, hasher: &mut DefaultHasher) {
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        ((meta.permissions().mode() & 0o644).max(0o600)).hash(hasher);
    }
}
