#![allow(unused_imports)]
use super::*;

/// Sync one folder: publish it when it differs from the served page,
/// otherwise leave it alone. Safe to call from anywhere at any time; per
/// slug it runs one at a time. Without a pool (the standalone shape tests
/// use) the page is recorded in `pages.json` only.
pub async fn sync_slug<P: MeshPoolHost>(
    store: &PagesStore,
    pool: Option<Arc<P>>,
    slug: &str,
    options: SyncOptions,
) -> Result<SyncOutcome, SqliteError> {
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    let lock = slug_lock(slug);
    let _held = lock.lock().await;
    sync_slug_unlocked(store, pool, slug, options, None).await
}

pub(crate) async fn sync_slug_unlocked<P: MeshPoolHost>(
    store: &PagesStore,
    pool: Option<Arc<P>>,
    slug: &str,
    options: SyncOptions,
    visibility_override: Option<Visibility>,
) -> Result<SyncOutcome, SqliteError> {
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    let dir = store.slug_dir(slug);
    if !dir.is_dir() {
        return Ok(SyncOutcome::Missing);
    }
    if !dir.join(INDEX_FILE).is_file() {
        return Ok(SyncOutcome::Incomplete);
    }

    let inspected = tokio::task::spawn_blocking({
        let store = store.clone();
        let pool = pool.clone();
        let slug = slug.to_string();
        let options = options.clone();
        move || inspect(&store, pool.as_deref(), &slug, &options)
    })
    .await
    .map_err(|error| SqliteError::Other(format!("page inspect task join error: {error}")))??;
    let inspection = match inspected {
        Inspected::Pending { row_version } => return Ok(SyncOutcome::Pending { row_version }),
        Inspected::Invalid(message) => {
            write_error(&dir, &message);
            tracing::warn!(target: "pages", %slug, %message, "pages: folder not published");
            return Ok(SyncOutcome::Invalid(message));
        }
        Inspected::Ready(inspection) => inspection,
    };

    let visibility = visibility_override
        .or(inspection.config.visibility)
        .unwrap_or_else(|| {
            inspection
                .previous
                .as_ref()
                .map(|record| record.visibility)
                .unwrap_or(Visibility::Draft)
        });
    let Some(username) = inspection.username.clone() else {
        let message = "no proxy.ing username configured on this Mac".to_string();
        write_error(&dir, &message);
        return Ok(SyncOutcome::Invalid(message));
    };
    let username = username.trim().to_ascii_lowercase();
    if !is_valid_username(&username) {
        let message = format!("invalid proxy.ing username '{username}'");
        write_error(&dir, &message);
        return Ok(SyncOutcome::Invalid(message));
    }

    let unchanged = !options.force
        && inspection.previous.as_ref().is_some_and(|previous| {
            previous.files == inspection.files
                && previous.visibility == visibility
                && previous.username == username
                && (inspection.row.is_some() || pool.is_none())
        });
    if unchanged {
        clear_error(&dir);
        return Ok(SyncOutcome::Unchanged {
            version: inspection.row.as_ref().map(|row| row.version.clone()),
        });
    }

    let outcome = publish_in_place(
        store,
        pool.as_deref(),
        slug,
        &dir,
        &username,
        visibility,
        &inspection.config,
        inspection.previous.as_ref(),
    )
    .await?;
    clear_error(&dir);
    tracing::info!(
        target: "pages",
        "pages: published {slug} from its folder version={} visibility={}",
        &outcome.version[..8.min(outcome.version.len())],
        visibility.as_str()
    );
    announce(pool.as_deref(), slug);
    Ok(SyncOutcome::Published(Box::new(outcome)))
}

/// Seed `<data_dir>/pages/home/index.html` and `page.yaml` when the user has
/// no `home` folder yet, has not removed `home`, and has no replicated
/// `page_manifests` row for `home`. Just like default agents and default
/// parties, this ships a default `/p/home` in the user's `pages/` directory
/// that they or their Proxy agent can freely edit on disk.
pub fn ensure_default_home_page<P: MeshPoolHost>(store: &PagesStore, pool: Option<&P>) {
    let home_dir = store.slug_dir(HOME_SLUG);
    if home_dir.exists() || store.is_removed(HOME_SLUG) {
        return;
    }
    if let Some(pool) = pool
        && let Ok(db) = pool.get()
        && read_row(&db, HOME_SLUG).ok().flatten().is_some()
    {
        return;
    }
    if std::fs::create_dir_all(&home_dir).is_ok() {
        let _ = std::fs::write(home_dir.join(INDEX_FILE), DEFAULT_HOME_INDEX_HTML);
        let _ = std::fs::write(home_dir.join(PAGE_CONFIG_FILE), DEFAULT_HOME_PAGE_YAML);
    }
}

/// Sync every candidate folder once: the boot pass, after the manifest
/// sweep, so folders written while Proxy was off get their page. Failures
/// are logged per slug and never stop the pass.
pub async fn sync_all<P: MeshPoolHost>(store: PagesStore, pool: Arc<P>) {
    ensure_default_home_page(&store, Some(&pool));
    for slug in candidate_slugs(&store) {
        match sync_slug(
            &store,
            Some(Arc::clone(&pool)),
            &slug,
            SyncOptions::default(),
        )
        .await
        {
            Ok(SyncOutcome::Published(_)) | Ok(SyncOutcome::Invalid(_)) => {}
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(target: "pages", %slug, %error, "pages: boot folder sync failed")
            }
        }
    }
}

/// The folder for `slug` is gone from a running Proxy: unpublish it, as
/// `proxy page remove` would, when this Mac holds a live row for its own
/// username and has not already seen it removed. Returns whether a remove
/// was recorded. A folder that vanishes while Proxy is off is not this
/// path: the boot sweep rebuilds it from the row, and `proxy page remove`
/// is the way to take a page down then.
pub fn withdraw_missing<P: MeshPoolHost>(
    store: &PagesStore,
    pool: &P,
    slug: &str,
) -> Result<bool, SqliteError> {
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    if store.slug_dir(slug).exists() || store.is_removed(slug) {
        return Ok(false);
    }
    let db = pool.get()?;
    let Some(row) = read_row(&db, slug)? else {
        return Ok(false);
    };
    if local_username(store, &db).as_deref() != Some(row.username.as_str()) {
        return Ok(false);
    }
    let _guard = store_guard();
    let had_row = crate::pages::manifest::record_remove(&db, slug)?;
    crate::pages::manifest::finish_local_remove(&db, store, slug)?;
    drop(_guard);
    if had_row {
        tracing::info!(target: "pages", "pages: {slug} removed (its folder was deleted)");
        announce(Some(pool), slug);
    }
    Ok(had_row)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_in_place(
    store: &PagesStore,
    pool: Option<&impl MeshPoolHost>,
    slug: &str,
    dir: &Path,
    username: &str,
    visibility: Visibility,
    config: &PageConfig,
    previous: Option<&PageRecord>,
) -> Result<PublishOutcome, SqliteError> {
    let mut warnings = Vec::new();
    let html = std::fs::read_to_string(dir.join(INDEX_FILE)).unwrap_or_default();
    let title = config
        .title
        .clone()
        .or_else(|| document_title(&html))
        .unwrap_or_else(|| humanize(slug));
    let title = truncate_chars(title.trim(), MAX_TITLE_CHARS);
    let description = config
        .description
        .clone()
        .or_else(|| document_description(&html))
        .unwrap_or_default();
    let description = truncate_chars(description.trim(), MAX_DESCRIPTION_CHARS);

    let (og_image, og_source) =
        preview::prepare_preview(dir, &title, username, slug, previous, &mut warnings).await;
    let icon = match bundle_icon(dir) {
        Ok(icon) => icon,
        Err(warning) => {
            warnings.push(warning);
            None
        }
    };

    let meta = crate::pages::publish::PageMeta {
        title: title.clone(),
        description: description.clone(),
        username: username.to_string(),
        slug: slug.to_string(),
        og_image,
        icon: icon.clone(),
    };
    let files = tokio::task::spawn_blocking({
        let dir = dir.to_path_buf();
        move || collect_files(&dir)
    })
    .await
    .map_err(|error| SqliteError::Other(format!("page collect task join error: {error}")))??;
    let record = PageRecord {
        slug: slug.to_string(),
        title,
        description,
        published_at: chrono::Utc::now().to_rfc3339(),
        username: username.to_string(),
        url: meta.url(),
        og_image: meta.og_image.is_some(),
        og_image_url: meta.og_image_url(),
        icon_url: meta.icon_url(),
        files,
        visibility,
        index_prepared: false,
        og_source,
        icon_size: icon.map(|icon| icon.size),
        warnings: warnings.clone(),
    };
    let page_json = serde_json::to_vec_pretty(&record)?;
    let version = version_of(&page_json);

    tokio::task::spawn_blocking({
        let store = store.clone();
        let dir = dir.to_path_buf();
        let record = record.clone();
        let page_json = page_json.clone();
        let version = version.clone();
        let db = pool.map(MeshPoolHost::get).transpose()?;
        move || -> Result<(), SqliteError> {
            let manifest_path = dir.join(PAGE_MANIFEST_FILE);
            let prev_manifest = std::fs::read(&manifest_path).ok();
            write_manifest(&dir, &page_json)?;
            let result = (|| -> Result<(), SqliteError> {
                store_bundle_content(store.data_dir(), &dir, &record.files)?;
                pin_bundle_times(&dir, &record.published_at)?;
                let _guard = store_guard();
                match db.as_ref() {
                    Some(db) => commit_publish(db, &store, &record, &page_json, None).map(|_| ()),
                    None => {
                        store.clear_removed(&record.slug);
                        store.upsert_index(PageIndexEntry::from(&record))
                    }
                }
            })();
            let db_committed = db.as_ref()
                .and_then(|db| read_row(db, &record.slug).ok().flatten())
                .is_some_and(|row| row.version == version);
            if let Err(ref error) = result {
                if db_committed {
                    tracing::warn!(target: "pages", slug = %record.slug, %error, "pages: publish committed but index rebuild failed");
                    return Ok(());
                }
                match prev_manifest {
                    Some(bytes) => { let _ = write_manifest(&dir, &bytes); }
                    None => { let _ = std::fs::remove_file(&manifest_path); }
                }
            }
            result
        }
    })
    .await
    .map_err(|error| SqliteError::Other(format!("page commit task join error: {error}")))??;

    Ok(PublishOutcome {
        record,
        local_dir: dir.to_path_buf(),
        warnings,
        page_json,
        version,
    })
}

/// Write `page.json` atomically: a request never sees a half-written
/// manifest, and the replicator's "page.json equals the row" check reads
/// either the old bytes or the new.
pub(crate) fn write_manifest(dir: &Path, page_json: &[u8]) -> Result<(), SqliteError> {
    let scratch = dir.join(MANIFEST_SCRATCH);
    std::fs::write(&scratch, page_json)?;
    if let Err(error) = std::fs::rename(&scratch, dir.join(PAGE_MANIFEST_FILE)) {
        let _ = std::fs::remove_file(&scratch);
        return Err(error.into());
    }
    Ok(())
}

/// `page.error.txt`: why the folder is not published. Best effort.
pub(crate) fn write_error(dir: &Path, message: &str) {
    let text = format!(
        "This folder is not published.\n\n{message}\n\nFix the problem and save; Proxy retries on the next change. This file is removed when the page publishes.\n"
    );
    let _ = std::fs::write(dir.join(PAGE_ERROR_FILE), text);
}

pub(crate) fn clear_error(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(PAGE_ERROR_FILE));
}

/// The error a folder currently carries, if any.
pub fn read_error(store: &PagesStore, slug: &str) -> Option<String> {
    if !is_valid_slug(slug) {
        return None;
    }
    let text = std::fs::read_to_string(store.slug_dir(slug).join(PAGE_ERROR_FILE)).ok()?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    lines.next()?;
    lines.next().map(|line| line.trim().to_string())
}

pub(crate) fn announce<P: MeshPoolHost>(pool: Option<&P>, slug: &str) {
    if let Some(pool) = pool {
        pool.notify_pages_changed(slug);
        if let Some(mesh) = pool.mesh_context() {
            mesh.kick_pages(PagesKick::Drain);
        }
    }
}

/// `my-page-name` -> `My Page Name`: the title a folder gets when neither
/// `page.yaml` nor `index.html` names one.
pub fn humanize(slug: &str) -> String {
    slug.split('-')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

pub struct UnrecordedFolderSummary {
    pub title: String,
    pub description: String,
    pub published_at: String,
    pub visibility: Visibility,
    pub og_image_file: Option<&'static str>,
}

pub fn inspect_unrecorded_folder(dir: &Path, slug: &str) -> Option<UnrecordedFolderSummary> {
    let index_path = dir.join(INDEX_FILE);
    if !index_path.is_file() {
        return None;
    }
    let cfg = PageConfig::read(dir).unwrap_or_default();
    let html = std::fs::read_to_string(&index_path).ok();
    let title = cfg
        .title
        .or_else(|| html.as_deref().and_then(document_title))
        .unwrap_or_else(|| humanize(slug));
    let description = cfg
        .description
        .or_else(|| html.as_deref().and_then(document_description))
        .unwrap_or_default();
    let published_at = preview::mtime(&index_path)
        .or_else(|| preview::mtime(dir))
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
        .unwrap_or_default();
    let visibility = cfg.visibility.unwrap_or(Visibility::Draft);
    let og_image_file = if dir.join(OG_IMAGE_FILE).is_file() {
        Some(OG_IMAGE_FILE)
    } else if dir.join(preview::OG_PNG_FILE).is_file() {
        Some(preview::OG_PNG_FILE)
    } else {
        None
    };
    Some(UnrecordedFolderSummary {
        title,
        description,
        published_at,
        visibility,
        og_image_file,
    })
}

/// Update visibility under `slug_lock`, reconciling `page.yaml` against the durable DB row.
pub async fn set_visibility<P: MeshPoolHost>(
    store: &PagesStore,
    pool: Option<Arc<P>>,
    slug: &str,
    visibility: Visibility,
    username: Option<String>,
) -> Result<SyncOutcome, SqliteError> {
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    let lock = slug_lock(slug);
    let _held = lock.lock().await;
    let dir = store.slug_dir(slug);
    if !dir.is_dir() || dir.join("share.json").exists() {
        return Ok(SyncOutcome::Missing);
    }
    if !dir.join(INDEX_FILE).is_file() {
        return Ok(SyncOutcome::Incomplete);
    }
    if let Err(msg) = PageConfig::read(&dir) {
        return Ok(SyncOutcome::Invalid(msg));
    }
    let yaml_path = dir.join(PAGE_CONFIG_FILE);
    let prev_yaml = std::fs::read(&yaml_path).ok();
    let prev_err = std::fs::read(dir.join(PAGE_ERROR_FILE)).ok();
    PageConfig::set_visibility_preserving(&dir, visibility)?;
    let opts = SyncOptions {
        username,
        force: false,
    };
    let res = sync_slug_unlocked(store, pool.clone(), slug, opts, Some(visibility)).await;
    let ok = matches!(
        res,
        Ok(SyncOutcome::Published(_)) | Ok(SyncOutcome::Unchanged { .. })
    );
    if !ok {
        let committed_vis = pool
            .as_ref()
            .and_then(|p| p.get().ok())
            .and_then(|db| read_row(&db, slug).ok().flatten())
            .and_then(|r| serde_json::from_slice::<PageRecord>(&r.page_json).ok())
            .map(|rec| rec.visibility);
        if committed_vis != Some(visibility) {
            match prev_yaml {
                Some(bytes) => {
                    let _ = std::fs::write(&yaml_path, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&yaml_path);
                }
            }
            match prev_err {
                Some(bytes) => {
                    let _ = std::fs::write(dir.join(PAGE_ERROR_FILE), bytes);
                }
                None => clear_error(&dir),
            }
        }
    }
    res
}
