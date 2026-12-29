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

mod sweep;

#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::OptionalExtension;

pub use sweep::{SweepReport, spawn_boot_sweep, sweep_emit, sweep_pooled};

use super::publish::{MAX_BUNDLE_BYTES, PageRecord};
use super::store::{local_username, version_of};
use super::{PageIndexEntry, PagesStore, is_valid_slug};
use crate::mesh_sync::host::MeshDbHost;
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
    /// The manifest the row carries, validated for slug, version, and file paths.
    pub fn record(&self) -> Result<PageRecord, SqliteError> {
        if self.page_json.len() > MAX_MANIFEST_BYTES {
            return Err(SqliteError::Other("manifest exceeds size cap".to_string()));
        }
        let record: PageRecord = serde_json::from_slice(&self.page_json)?;
        if !is_valid_slug(&self.slug) || record.slug != self.slug {
            return Err(SqliteError::Other("manifest slug mismatch".to_string()));
        }
        if record.username != self.username {
            return Err(SqliteError::Other("manifest username mismatch".to_string()));
        }
        if version_of(&self.page_json) != self.version {
            return Err(SqliteError::Other("manifest version mismatch".to_string()));
        }
        super::replicate::validate_files(&record.files, self.bundle_bytes)
            .map_err(SqliteError::Other)?;
        Ok(record)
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
    head.and_then(|(device_hex, origin, payload)| {
        if payload.is_empty() {
            return None;
        }
        Some(ProxyDbOp::decode(&payload).map(|op| NewestHead {
            device_hex,
            origin,
            mutation: op.mutation,
        }))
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
