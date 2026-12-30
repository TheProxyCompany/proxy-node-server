#![allow(unused_imports)]
use super::super::*;
use super::{clear_error, sync_slug_unlocked};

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
    set_visibility_unlocked(store, pool, slug, visibility, username).await
}

pub(super) async fn set_visibility_unlocked<P: MeshPoolHost>(
    store: &PagesStore,
    pool: Option<Arc<P>>,
    slug: &str,
    visibility: Visibility,
    username: Option<String>,
) -> Result<SyncOutcome, SqliteError> {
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
