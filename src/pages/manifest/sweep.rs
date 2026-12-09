use std::sync::Arc;

use super::{
    ManifestRow, NewestHead, TABLE, commit_publish, newest_head, read_row, rebuild_index,
    withdraw_bundle,
};
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::pages::PagesStore;
use crate::pages::publish::{PageRecord, collect_files};
use crate::pages::store::{
    STALE_DIR_AGE, pin_bundle_times, store_bundle_content, store_guard, version_of,
};
use crate::sqlite::SqliteError;

/// What one origin-side sweep did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Pre-mesh bundles that gained a row and an op.
    pub adopted: Vec<String>,
    /// Bundles removed because their newest head is a Delete.
    pub withdrawn: Vec<String>,
    /// Rows whose current image was put on the wire (written while the mesh
    /// context was detached).
    pub reemitted: Vec<String>,
    /// Local publishes whose swap landed but whose transaction did not.
    pub rerecorded: Vec<String>,
    /// Slugs skipped this sweep with the reason: an unreadable file, a
    /// directory that would not go, a commit that failed. The next sweep
    /// tries them again; nothing else waits on them.
    pub failed: Vec<(String, String)>,
    /// Stale `.staging-*` / `.trash-*` directories reaped.
    pub reaped: usize,
}

/// What the sweep did with one slug directory.
enum SweepAction {
    Adopted,
    Withdrawn,
    Reemitted,
    Rerecorded,
}

/// The origin-side sweep over every slug directory on disk. Per slug, by
/// (row, newest head):
///
/// - no row, no history: a pre-mesh page (or one published on a build
///   before this table): adopt it -- store its files into `content/`, pin
///   mtimes, record the row and op from its `page.json`;
/// - no row, Delete head: withdraw the directory (a remove that crashed
///   after its transaction, or a remote unpublish the replicator has not
///   finished) and write the removed marker;
/// - row present, same version on disk: put the row image on the wire if
///   the newest logged image does not already cover it;
/// - row present, different version on disk, and a `.publish-intent`
///   marker naming the disk version: re-record it (a local publish whose
///   swap landed but whose transaction did not);
/// - anything else: left to the replicator, which re-materializes the row.
///
/// Never mints a Delete: a missing directory is the replicator's to
/// rebuild, not evidence of an unpublish. A missing store root sweeps as
/// empty. A slug whose files cannot be read, copied, pinned or removed
/// (a foreign-owned asset, a directory that will not go) is reported in
/// `failed` and skipped, so one broken bundle never blocks the sweep of
/// the rest; a database read failure is fatal. Caller holds the store
/// lock.
pub fn sweep_emit(db: &impl MeshDbHost, store: &PagesStore) -> Result<SweepReport, SqliteError> {
    let mut report = SweepReport {
        reaped: store.reap_stale_dirs(STALE_DIR_AGE),
        ..SweepReport::default()
    };
    for slug in store.slug_dirs() {
        let Some(bytes) = store.read_manifest_bytes(&slug) else {
            continue;
        };
        let record: PageRecord = match serde_json::from_slice(&bytes) {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(target: "pages", %slug, %error, "pages: page.json does not parse; skipped");
                continue;
            }
        };
        if record.slug != slug {
            tracing::warn!(
                target: "pages",
                %slug,
                manifest_slug = %record.slug,
                "pages: page.json names another slug; skipped"
            );
            continue;
        }
        let row = read_row(db, &slug)?;
        let head = newest_head(db, &slug)?;
        match sweep_slug(db, store, &record, &bytes, row, head) {
            Ok(Some(SweepAction::Adopted)) => report.adopted.push(slug),
            Ok(Some(SweepAction::Withdrawn)) => report.withdrawn.push(slug),
            Ok(Some(SweepAction::Reemitted)) => report.reemitted.push(slug),
            Ok(Some(SweepAction::Rerecorded)) => report.rerecorded.push(slug),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(target: "pages", %slug, %error, "pages: sweep skipped slug");
                report.failed.push((slug, error.to_string()));
            }
        }
    }
    if !report.withdrawn.is_empty() {
        rebuild_index(db, store)?;
    }
    Ok(report)
}

/// One slug directory of the sweep, by (row, newest head). Whatever fails
/// here is that slug's alone.
fn sweep_slug(
    db: &impl MeshDbHost,
    store: &PagesStore,
    record: &PageRecord,
    bytes: &[u8],
    row: Option<ManifestRow>,
    head: Option<NewestHead>,
) -> Result<Option<SweepAction>, SqliteError> {
    let slug = record.slug.as_str();
    let disk_version = version_of(bytes);
    match (row, head) {
        (None, None) => Ok(adopt(db, store, record, bytes)?.then_some(SweepAction::Adopted)),
        (None, Some(head)) if head.is_delete() => {
            withdraw_bundle(store, slug)?;
            tracing::info!(target: "pages", "mesh pages: withdrew {slug} (tombstone)");
            Ok(Some(SweepAction::Withdrawn))
        }
        (None, Some(_)) => Ok(None),
        (Some(row), _) if row.version == disk_version => {
            store.clear_publish_intent(slug);
            Ok(reemit_if_uncovered(db, slug)?.then_some(SweepAction::Reemitted))
        }
        (Some(_), _) => {
            if store.publish_intent(slug).as_deref() != Some(disk_version.as_str()) {
                store.clear_publish_intent(slug);
                return Ok(None);
            }
            let dir = store.slug_dir(slug);
            store_bundle_content(store.data_dir(), &dir, &record.files)?;
            pin_bundle_times(&dir, &record.published_at)?;
            commit_publish(db, store, record, bytes, None)?;
            tracing::info!(
                target: "pages",
                "pages: re-recorded interrupted publish slug={slug} version={}",
                &disk_version[..8.min(disk_version.len())]
            );
            Ok(Some(SweepAction::Rerecorded))
        }
    }
}

/// Adopt a bundle that predates the manifest row: only when its files are
/// exactly what its `page.json` says, so the row a peer materializes from
/// is what this Mac serves.
fn adopt(
    db: &impl MeshDbHost,
    store: &PagesStore,
    record: &PageRecord,
    page_json: &[u8],
) -> Result<bool, SqliteError> {
    let dir = store.slug_dir(&record.slug);
    if collect_files(&dir)? != record.files {
        tracing::warn!(
            target: "pages",
            slug = %record.slug,
            "pages: on-disk bundle disagrees with its page.json; not adopting"
        );
        return Ok(false);
    }
    store_bundle_content(store.data_dir(), &dir, &record.files)?;
    pin_bundle_times(&dir, &record.published_at)?;
    let version = commit_publish(db, store, record, page_json, None)?;
    tracing::info!(
        target: "pages",
        "pages: adopted pre-mesh page slug={} version={}",
        record.slug,
        &version[..8]
    );
    Ok(true)
}

/// Put the row's current image on the wire when the newest logged image
/// does not cover it. The coverage check runs on the read path first, so a
/// steady state opens no write transaction.
fn reemit_if_uncovered(db: &impl MeshDbHost, slug: &str) -> Result<bool, SqliteError> {
    if db.mesh_context().is_none() {
        return Ok(false);
    }
    let key: &[(&str, &str)] = &[("slug", slug)];
    let Some(columns) = crate::mesh_sync::read_row_image_keyed(db.sqlite_conn(), TABLE, key)?
    else {
        return Ok(false);
    };
    if crate::mesh_sync::emit::upsert_covered_by_newest(db.sqlite_conn(), TABLE, key, &columns)? {
        return Ok(false);
    }
    db.with_immediate_transaction("pages_sweep", || db.emit_row_upsert_keyed(TABLE, key))?;
    Ok(true)
}

/// One sweep on the blocking pool, under the store lock: what the server
/// runs once at boot so pre-mesh bundles gain their row before the first
/// replica asks for them, and what the replicator runs on every pass.
pub fn sweep_pooled<P: MeshPoolHost>(
    pool: &P,
    store: &PagesStore,
) -> Result<SweepReport, SqliteError> {
    let db = pool.get()?;
    let _guard = store_guard();
    sweep_emit(&db, store)
}

/// Spawn [`sweep_pooled`] once, logging the outcome, then the folder pass
/// ([`crate::pages::folder::sync_all`]) so folders written while Proxy was off get
/// their page. Failures are logged, never fatal: the replicator's next pass
/// repeats the sweep, the watcher the folder sync.
pub fn spawn_boot_sweep<P: MeshPoolHost>(pool: Arc<P>, store: PagesStore) {
    tokio::spawn(async move {
        let sweep = tokio::task::spawn_blocking({
            let pool = Arc::clone(&pool);
            let store = store.clone();
            move || sweep_pooled(&pool, &store)
        })
        .await;
        match sweep {
            Ok(Ok(report)) => {
                if report != SweepReport::default() {
                    tracing::info!(target: "pages", ?report, "pages: boot sweep");
                }
            }
            Ok(Err(error)) => tracing::warn!(target: "pages", %error, "pages: boot sweep failed"),
            Err(error) => tracing::warn!(target: "pages", %error, "pages: boot sweep panicked"),
        }
        crate::pages::folder::sync_all(store, pool).await;
    });
}
