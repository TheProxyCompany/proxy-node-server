#[allow(unused_imports)]
use crate::mesh_sync::op::{ProxyDbOpExt as _, ScalarSqlExt as _};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;

use super::Bundle;
use crate::mesh_sync::host::MeshDbHost;
use crate::mesh_sync::op::{self, Mutation, ProxyDbOp, Scalar};
use crate::pages::manifest::{
    TABLE, explicitly_tombstoned, read_row, rebuild_index, withdraw_bundle,
};
use crate::pages::publish::{PublishedFile, collect_files};
use crate::pages::store::{content_reference, pin_bundle_times, store_guard};
use crate::pages::{PAGE_MANIFEST_FILE, PagesStore, is_valid_slug};
use crate::sqlite::SqliteError;

/// Assemble `<root>/.staging-<slug>-<uuid>` from `content/`, write
/// `page.json` verbatim from the row, require [`collect_files`] to equal
/// the manifest (deleting any content file whose sha disagrees), pin
/// mtimes, then under the store lock and inside one transaction re-read
/// the row, swap in, clear the markers and rebuild the index. Any error
/// removes the staging directory; nothing here ever runs Chrome or sips.
pub fn commit_bundle(
    db: &impl MeshDbHost,
    store: &PagesStore,
    bundle: &Bundle,
) -> Result<(), SqliteError> {
    let slug = bundle.row.slug.as_str();
    if !is_valid_slug(slug) {
        return Err(SqliteError::InvalidArgument(format!(
            "invalid slug '{slug}'"
        )));
    }
    store.ensure_root_dir()?;
    let staging = store
        .root()
        .join(format!(".staging-{slug}-{}", uuid::Uuid::new_v4()));
    let outcome = assemble(store, bundle, &staging).and_then(|()| {
        let _guard = store_guard();
        db.with_immediate_transaction("pages_materialize", || {
            let current = read_row(db, slug)?.map(|row| row.version);
            if current.as_deref() != Some(bundle.row.version.as_str()) {
                return Err(SqliteError::Other(format!(
                    "manifest for {slug} changed during the fetch (now {})",
                    current.as_deref().unwrap_or("gone")
                )));
            }
            store.swap_in(&staging, slug)
        })?;
        store.clear_removed(slug);
        store.clear_publish_intent(slug);
        rebuild_index(db, store)?;
        Ok(())
    });
    if outcome.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    outcome
}

/// Copy every manifest file from `content/` into `staging`, write the
/// manifest, verify the assembled bundle against it, pin mtimes.
fn assemble(store: &PagesStore, bundle: &Bundle, staging: &Path) -> Result<(), SqliteError> {
    let content_dir = store.content_dir();
    for file in &bundle.record.files {
        let target = staging.join(&file.path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if file.bytes == 0 && file.sha256 == crate::pages::store::EMPTY_SHA256 {
            std::fs::write(&target, b"")
                .map_err(|error| SqliteError::Other(format!("{}: {error}", file.path)))?;
            continue;
        }
        let source = content_dir.join(content_reference(file));
        std::fs::copy(&source, &target)
            .map_err(|error| SqliteError::Other(format!("{}: {error}", file.path)))?;
    }
    std::fs::write(staging.join(PAGE_MANIFEST_FILE), &bundle.row.page_json)?;
    verify_assembled(&content_dir, staging, &bundle.record.files)?;
    pin_bundle_times(staging, &bundle.record.published_at)
}

/// The assembled bundle must be exactly the manifest's file set: same
/// paths, sizes and hashes. On a mismatch every content file whose bytes
/// disagree with its declared sha is deleted, so the next pass fetches it
/// again instead of trusting it.
fn verify_assembled(
    content_dir: &Path,
    staging: &Path,
    expected: &[PublishedFile],
) -> Result<(), SqliteError> {
    let mut actual = collect_files(staging)?;
    actual.sort_by(|a, b| a.path.cmp(&b.path));
    let mut wanted = expected.to_vec();
    wanted.sort_by(|a, b| a.path.cmp(&b.path));
    if actual == wanted {
        return Ok(());
    }
    let found: HashMap<&str, &PublishedFile> = actual
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut discarded = Vec::new();
    for file in expected {
        let matches = found
            .get(file.path.as_str())
            .is_some_and(|actual| actual.sha256 == file.sha256 && actual.bytes == file.bytes);
        if !matches {
            let _ = std::fs::remove_file(content_dir.join(content_reference(file)));
            discarded.push(file.path.clone());
        }
    }
    Err(SqliteError::Other(format!(
        "verification failed: {} of {} files disagree with the manifest ({})",
        discarded.len(),
        expected.len(),
        discarded.join(", ")
    )))
}

/// Withdraw every slug directory whose row is gone and whose newest head
/// is a Delete, write the removed marker for every observed Delete (with
/// or without a directory), and clear markers for slugs that have a live
/// row again. Returns the slugs withdrawn, with the index rebuilt when any
/// were. A filesystem problem with one slug is logged and that slug is
/// skipped this pass, so one stubborn directory never stalls the rest; a
/// database error is fatal. Caller holds the store lock.
pub fn finish_tombstones(
    db: &impl MeshDbHost,
    store: &PagesStore,
) -> Result<Vec<String>, SqliteError> {
    if !store.is_storage_available() {
        return Ok(Vec::new());
    }
    let mut withdrawn = Vec::new();
    for slug in store.slug_dirs() {
        if read_row(db, &slug)?.is_some() || !explicitly_tombstoned(db, &slug)? {
            continue;
        }
        if let Err(error) = withdraw_bundle(store, &slug) {
            tracing::warn!(target: "pages", %slug, %error, "mesh pages: withdraw skipped slug");
            continue;
        }
        tracing::info!(target: "pages", "mesh pages: withdrew {slug} (tombstone)");
        withdrawn.push(slug);
    }
    for slug in tombstoned_slugs(db)? {
        if store.is_removed(&slug) || read_row(db, &slug)?.is_some() {
            continue;
        }
        if let Err(error) = store.mark_removed(&slug) {
            tracing::warn!(
                target: "pages",
                %slug,
                %error,
                "mesh pages: removed marker not written; retried next pass"
            );
        }
    }
    for slug in store.removed_slugs() {
        if read_row(db, &slug)?.is_some() {
            store.clear_removed(&slug);
        }
    }
    if !withdrawn.is_empty() {
        rebuild_index(db, store)?;
    }
    Ok(withdrawn)
}

/// Every `page_manifests` head this device holds: `(row_pk, payload)`.
pub fn head_payloads(db: &impl MeshDbHost) -> Result<Vec<(String, Vec<u8>)>, SqliteError> {
    let conn = db.sqlite_conn();
    let mut stmt = conn
        .prepare(
            "SELECT row_pk, payload FROM oplog_db.oplog_heads
             WHERE store_id = ?1 AND table_name = ?2
             ORDER BY row_pk",
        )
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads query: {error}")))?;
    let rows = stmt
        .query_map(rusqlite::params![op::STORE_ID, TABLE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads query: {error}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| SqliteError::Other(format!("{TABLE} heads read: {error}")))
}

/// The slug a decoded head names: its single text key, else the raw
/// `row_pk` (which for one text key is the same string).
pub fn head_slug(row_pk: &str, op: &ProxyDbOp) -> String {
    match op.key.first().map(|field| &field.val) {
        Some(Scalar::Text(slug)) => slug.clone(),
        _ => row_pk.to_string(),
    }
}

/// Slugs whose materialized head is a Delete: the positive unpublish
/// evidence this device holds, whether or not it ever held the bundle. A
/// head that does not decode, or whose key is not a slug this store could
/// hold (remote ops validate column names, never key values), is skipped
/// with a warning, never fatal and never acted on.
pub fn tombstoned_slugs(db: &impl MeshDbHost) -> Result<Vec<String>, SqliteError> {
    let mut slugs = Vec::new();
    for (row_pk, payload) in head_payloads(db)? {
        match ProxyDbOp::decode(&payload) {
            Ok(op) if matches!(op.mutation, Mutation::Delete) => {
                let slug = head_slug(&row_pk, &op);
                if is_valid_slug(&slug) {
                    slugs.push(slug);
                } else {
                    warn_malformed_head_once(&row_pk);
                }
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(
                target: "pages",
                %row_pk,
                %error,
                "mesh pages: manifest head does not decode; skipped"
            ),
        }
    }
    Ok(slugs)
}

/// Delete heads already reported, by `row_pk`: a malformed key is logged
/// once per process, not once per pass.
static MALFORMED_HEADS_WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn warn_malformed_head_once(row_pk: &str) {
    let mut warned = MALFORMED_HEADS_WARNED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if warned.insert(row_pk.to_string()) {
        tracing::warn!(
            target: "pages",
            %row_pk,
            "mesh pages: Delete head names an invalid slug; ignored"
        );
    }
}
