//! The `page_manifests` row side of Proxy Pages over the mesh.
//!
//! One replicated row per slug: the verbatim `page.json` bytes plus
//! `version` (sha256 of those bytes), `username`, `published_at` and
//! `bundle_bytes`. It rides the ordinary proxydb op-log --
//! `emit_row_upsert_keyed` / `emit_row_delete_keyed` inside the business
//! transaction, per-row LWW, a retained Delete tombstone -- and no bundle
//! byte ever enters an op: files travel content-addressed through
//! `<data_dir>/content/`.
//!
//! Rows are truth. `pages.json` is derived from the rows for the local
//! username ([`rebuild_index`]); a slug directory that disagrees with its
//! row is re-materialized from the row and `content/` by the replicator
//! ([`super::replicate`]); nothing but `proxy page remove` mints a Delete.
//! The one exception, gated by a `.publish-intent/` marker, is a local
//! publish whose swap landed but whose transaction did not: the sweep
//! records what the marker says it meant to record.
//!
//! Every function here that touches the store root assumes the caller holds
//! [`super::store::PAGES_STORE_LOCK`] (see the locking contract there); none
//! takes it.

#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::OptionalExtension;

use super::publish::{MAX_BUNDLE_BYTES, PageRecord, collect_files};
use super::store::{
    STALE_DIR_AGE, local_username, pin_bundle_times, store_bundle_content, store_guard, version_of,
};
use super::{PageIndexEntry, PagesStore, is_valid_slug};
use crate::mesh_sync::host::{MeshDbHost, MeshPoolHost};
use crate::mesh_sync::op::{self, Mutation, ProxyDbOp};
use crate::sqlite::SqliteError;

/// The replicated table.
pub const TABLE: &str = "page_manifests";
/// A manifest a replica will parse: `page.json` is a few KB in practice.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Files a replica will fetch for one bundle.
pub const MAX_FILES: usize = 4096;
/// Bytes a replica will fetch for one bundle: the publish cap counts source
/// files only, so the served bundle (og.jpg, the rewritten index) may run
/// a little over it.
pub const MAX_REPLICA_BUNDLE_BYTES: u64 = MAX_BUNDLE_BYTES + 1024 * 1024;

/// One `page_manifests` row.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestRow {
    pub slug: String,
    pub username: String,
    pub version: String,
    pub published_at: String,
    pub bundle_bytes: u64,
    pub page_json: Vec<u8>,
}

impl ManifestRow {
    /// The manifest the row carries.
    pub fn record(&self) -> Result<PageRecord, SqliteError> {
        Ok(serde_json::from_slice(&self.page_json)?)
    }
}

/// `sum(files[].bytes)`: what the row's `bundle_bytes` holds.
pub fn bundle_bytes(record: &PageRecord) -> u64 {
    record.files.iter().map(|file| file.bytes).sum()
}

fn row_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<ManifestRow> {
    Ok(ManifestRow {
        slug: row.get(0)?,
        username: row.get(1)?,
        version: row.get(2)?,
        published_at: row.get(3)?,
        bundle_bytes: row.get::<_, i64>(4)?.max(0) as u64,
        page_json: row.get(5)?,
    })
}

const ROW_COLUMNS: &str = "slug, username, version, published_at, bundle_bytes, page_json";

/// The row for `slug`, if any.
pub fn read_row(db: &impl MeshDbHost, slug: &str) -> Result<Option<ManifestRow>, SqliteError> {
    db.sqlite_conn()
        .query_row(
            &format!("SELECT {ROW_COLUMNS} FROM {TABLE} WHERE slug = ?1"),
            rusqlite::params![slug],
            row_from,
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("{TABLE} read: {error}")))
}

/// Every row, newest publish first, slug as the tiebreak: the order
/// `pages.json` lists them in on every Mac.
pub fn live_rows(db: &impl MeshDbHost) -> Result<Vec<ManifestRow>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {ROW_COLUMNS} FROM {TABLE} ORDER BY published_at DESC, slug ASC"
        ))
        .map_err(|error| SqliteError::Other(format!("{TABLE} query: {error}")))?;
    let rows = stmt
        .query_map([], row_from)
        .map_err(|error| SqliteError::Other(format!("{TABLE} query: {error}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("{TABLE} read: {error}")))
}

/// The newest logged op covering one row: who authored it (lowercase hex
/// mesh device id), whether it was minted here, and what it did.
#[derive(Debug, Clone, PartialEq)]
pub struct NewestHead {
    pub device_hex: String,
    /// [`op::ORIGIN_LOCAL`] or [`op::ORIGIN_REMOTE`].
    pub origin: i64,
    pub mutation: Mutation,
}

impl NewestHead {
    pub fn is_local(&self) -> bool {
        self.origin == op::ORIGIN_LOCAL
    }

    pub fn is_delete(&self) -> bool {
        matches!(self.mutation, Mutation::Delete)
    }
}

/// The newest op covering `slug`, from the heads index when it holds one,
/// else the LWW scan over the log. `None` when the row has no history.
pub fn newest_head(db: &impl MeshDbHost, slug: &str) -> Result<Option<NewestHead>, SqliteError> {
    let row_pk = op::row_pk_of(&[("slug", slug)]);
    let local = crate::mesh_sync::party_files::local_device_hex(db)?;
    let conn = db.sqlite_conn();
    let decode = |row: &rusqlite::Row<'_>| {
        let author = hex::encode(row.get::<_, Vec<u8>>(0)?);
        let origin = match row.get::<_, Option<i64>>(1)? {
            Some(origin) => origin,
            None if local.as_deref() == Some(author.as_str()) => op::ORIGIN_LOCAL,
            None => op::ORIGIN_REMOTE,
        };
        Ok((author, origin, row.get::<_, Vec<u8>>(2)?))
    };
    let head = conn
        .query_row(
            "SELECT heads.device_id, history.origin, heads.payload
             FROM oplog_db.oplog_heads AS heads
             LEFT JOIN oplog_db.oplog AS history ON history.op_id = heads.op_id
             WHERE heads.store_id = ?1 AND heads.table_name = ?2 AND heads.row_pk = ?3",
            rusqlite::params![op::STORE_ID, TABLE, row_pk],
            decode,
        )
        .optional()
        .map_err(|error| SqliteError::Other(format!("{TABLE} head lookup: {error}")))?;
    let head = match head {
        Some(head) => Some(head),
        None => conn
            .query_row(
                "SELECT device_id, origin, payload, envelope FROM oplog_db.oplog INDEXED BY idx_oplog_lww
                 WHERE store_id = ?1 AND table_name = ?2 AND row_pk = ?3 AND applied = 1
                 ORDER BY hlc DESC, device_id DESC, op_id DESC
                 LIMIT 1",
                rusqlite::params![op::STORE_ID, TABLE, row_pk],
                |row| {
                    let device_hex = hex::encode(row.get::<_, Vec<u8>>(0)?);
                    let origin = row.get::<_, i64>(1)?;
                    let payload: Vec<u8> = row.get(2)?;
                    let envelope: Vec<u8> = row.get(3)?;
                    let resolved = if !payload.is_empty() {
                        payload
                    } else {
                        crate::SignedOp::from_bytes(&envelope)
                            .map(|op| op.body.payload)
                            .unwrap_or_default()
                    };
                    Ok((device_hex, origin, resolved))
                },
            )
            .optional()
            .map_err(|error| SqliteError::Other(format!("{TABLE} op lookup: {error}")))?,
    };
    head.map(|(device_hex, origin, payload)| {
        Ok(NewestHead {
            device_hex,
            origin,
            mutation: ProxyDbOp::decode(&payload)?.mutation,
        })
    })
    .transpose()
}

/// Whether the newest op ever seen for `slug` is a Delete: positive
/// evidence of an unpublish. Row absence alone is never evidence.
pub fn explicitly_tombstoned(db: &impl MeshDbHost, slug: &str) -> Result<bool, SqliteError> {
    Ok(newest_head(db, slug)?.is_some_and(|head| head.is_delete()))
}

/// Write the row image for `record`. Runs inside the caller's transaction.
fn upsert_row(
    db: &impl MeshDbHost,
    record: &PageRecord,
    page_json: &[u8],
    version: &str,
) -> Result<(), SqliteError> {
    db.sqlite_conn()
        .execute(
            &format!(
                "INSERT INTO {TABLE} (slug, username, version, published_at, bundle_bytes, page_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(slug) DO UPDATE SET
                     username = excluded.username,
                     version = excluded.version,
                     published_at = excluded.published_at,
                     bundle_bytes = excluded.bundle_bytes,
                     page_json = excluded.page_json"
            ),
            rusqlite::params![
                record.slug,
                record.username,
                version,
                record.published_at,
                bundle_bytes(record) as i64,
                page_json,
            ],
        )
        .map_err(|error| SqliteError::Other(format!("{TABLE} upsert: {error}")))?;
    Ok(())
}

/// Record a publish: the row and its replication op in one transaction
/// with the swap of `staging` into `<root>/<slug>` (no swap when the bundle
/// is already in place, as when adopting or re-recording), then the index
/// derived from rows. Returns the version. Caller holds the store lock.
///
/// The `.publish-intent/<slug>` marker brackets the transaction so a crash
/// between the swap and a durable COMMIT is recognizable afterwards: the
/// sweep re-records exactly that version from disk and nothing else.
pub fn commit_publish(
    db: &impl MeshDbHost,
    store: &PagesStore,
    record: &PageRecord,
    page_json: &[u8],
    staging: Option<&Path>,
) -> Result<String, SqliteError> {
    let slug = record.slug.as_str();
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    let version = version_of(page_json);
    store.mark_publish_intent(slug, &version)?;
    db.with_immediate_transaction("pages_publish", || {
        upsert_row(db, record, page_json, &version)?;
        db.emit_row_upsert_keyed(TABLE, &[("slug", slug)])?;
        if let Some(staging) = staging {
            store.swap_in(staging, slug)?;
        }
        Ok(())
    })?;
    store.clear_publish_intent(slug);
    store.clear_removed(slug);
    if !rebuild_index(db, store)? {
        store.upsert_index(PageIndexEntry::from(record))?;
    }
    Ok(version)
}

/// Record an unpublish: delete the row and log the Delete tombstone in one
/// transaction. The tombstone is minted whenever the slug has a row or any
/// mesh history, so a remove reaches every Mac even when this one never
/// held the bundle. Returns whether a row existed. The caller then removes
/// the directory, writes the removed marker and rebuilds the index under
/// the store lock ([`finish_local_remove`]).
pub fn record_remove(db: &impl MeshDbHost, slug: &str) -> Result<bool, SqliteError> {
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    let had_history = newest_head(db, slug)?.is_some();
    db.with_immediate_transaction("pages_remove", || {
        let deleted = db
            .sqlite_conn()
            .execute(
                &format!("DELETE FROM {TABLE} WHERE slug = ?1"),
                rusqlite::params![slug],
            )
            .map_err(|error| SqliteError::Other(format!("{TABLE} delete: {error}")))?;
        if deleted > 0 || had_history {
            db.emit_row_delete_keyed(TABLE, &[("slug", slug)])?;
        }
        Ok(deleted > 0)
    })
}

/// Drop `<root>/<slug>` for an observed tombstone: the directory goes, the
/// removed marker is written, a stale publish-intent marker is cleared.
/// The index is the caller's to rebuild. Caller holds the store lock.
pub fn withdraw_bundle(store: &PagesStore, slug: &str) -> Result<(), SqliteError> {
    std::fs::remove_dir_all(store.slug_dir(slug))?;
    store.mark_removed(slug)?;
    store.clear_publish_intent(slug);
    Ok(())
}

/// The store side of a remove, after [`record_remove`] committed: drop the
/// bundle directory and its `pages.json` entry, write the removed marker,
/// rebuild the index from rows. Returns whether a directory or index entry
/// existed. Caller holds the store lock.
pub fn finish_local_remove(
    db: &impl MeshDbHost,
    store: &PagesStore,
    slug: &str,
) -> Result<bool, SqliteError> {
    let removed = store.remove_page(slug)?;
    store.mark_removed(slug)?;
    store.clear_publish_intent(slug);
    rebuild_index(db, store)?;
    Ok(removed)
}

static NO_USERNAME_WARNED: AtomicBool = AtomicBool::new(false);

/// Derive `pages.json` from the rows for the local proxy.ing username,
/// newest publish first: one serializer, so the listing is byte-identical
/// on every Mac that holds the same rows. Returns `false` (index left
/// alone, one warning per process) when no username is configured. Caller
/// holds the store lock.
pub fn rebuild_index(db: &impl MeshDbHost, store: &PagesStore) -> Result<bool, SqliteError> {
    let Some(username) = local_username(store, db) else {
        if !NO_USERNAME_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                target: "pages",
                "pages: no proxy.ing username configured; pages.json not rebuilt"
            );
        }
        return Ok(false);
    };
    let mut entries = Vec::new();
    for row in live_rows(db)? {
        if row.username != username || !is_valid_slug(&row.slug) {
            continue;
        }
        match row.record() {
            Ok(record) => entries.push(PageIndexEntry::from(&record)),
            Err(error) => tracing::warn!(
                target: "pages",
                slug = %row.slug,
                %error,
                "pages: manifest row does not parse; left out of pages.json"
            ),
        }
    }
    store.write_index(&entries)?;
    Ok(true)
}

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
/// ([`super::folder::sync_all`]) so folders written while Proxy was off get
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
        super::folder::sync_all(store, pool).await;
    });
}
