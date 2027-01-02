//! Background mesh content-blob pull for avatars, `message_attachments`, and
//! Move `proxy://content/<sha256>.<ext>` references.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::StreamExt as _;

use crate::content_store::storage::{attachment_reference, ensure_blob, exists, parse_content_ref};
use crate::mesh_sync::MeshContext;
use crate::mesh_sync::host::{MeshDbHost, MeshGraphApplier, MeshPoolHost};
use crate::mesh_sync::pull_policy::mesh_allowed;
use crate::sqlite::SqliteError;

const RECENT_ATTACHMENT_SCAN_LIMIT: i64 = 200;
const MAX_CONCURRENT_BLOB_FETCHES: usize = 4;
const CONTENT_BLOBS_TICK: Duration = Duration::from_secs(60);

fn is_valid_content_reference(reference: &str) -> bool {
    !reference.starts_with("proxy://") && parse_content_ref(reference).is_some()
}

/// Coalescing background worker driven by [`MeshContext::kick_content_blobs`]
/// and a 60s fallback tick so slow or unreachable blob peers never stall oplog
/// drains, discovery ticks, or `/party-wake` handlers.
pub async fn run_content_blobs_worker<P, G>(
    pool: Arc<P>,
    graph: G,
    mesh: Arc<MeshContext>,
    data_root: PathBuf,
) where
    P: MeshPoolHost,
    G: MeshGraphApplier<P>,
{
    let mut tick = tokio::time::interval(CONTENT_BLOBS_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = mesh.content_blobs_changed.notified() => {}
            _ = tick.tick() => {}
        }
        if !mesh_allowed(&data_root) {
            return;
        }
        let mut older_than = i64::MAX;
        loop {
            let continue_scan =
                content_blobs_pass(&pool, &graph, &mesh, &data_root, &mut older_than).await;
            if older_than == i64::MAX || !continue_scan || !mesh_allowed(&data_root) {
                break;
            }
        }
    }
}

/// Fetch missing `proxy://content/<sha256>.<ext>` blobs from connected mesh peers.
///
/// The first pass of a sweep (`*older_than == i64::MAX`) reads the newest
/// [`RECENT_ATTACHMENT_SCAN_LIMIT`] `message_attachments` rows plus Move and
/// avatar references once. Follow-up passes read one older keyset page per step,
/// advancing `*older_than` until history reaches `i64::MAX` even if an earlier
/// page had permanently missing blobs. Failed references stay absent on disk so
/// the next sweep retries them without stalling older pages.
pub async fn content_blobs_pass<P, G>(
    pool: &Arc<P>,
    graph: &G,
    mesh: &Arc<MeshContext>,
    data_root: &Path,
    older_than: &mut i64,
) -> bool
where
    P: MeshPoolHost,
    G: MeshGraphApplier<P>,
{
    let peers = mesh.peer_base_urls(&[]);
    if peers.is_empty() {
        return false;
    }
    let cursor = *older_than;
    let include_ancillary = cursor == i64::MAX;
    let pool_clone = Arc::clone(pool);
    let root_clone = data_root.to_path_buf();
    type MissingBlobPage = (
        Vec<String>,
        HashSet<String>,
        HashMap<String, HashSet<String>>,
        HashMap<String, HashSet<String>>,
        i64,
    );
    let missing_info =
        tokio::task::spawn_blocking(move || -> Result<MissingBlobPage, SqliteError> {
            let db = pool_clone.get()?;
            let mut refs = HashSet::new();
            let mut ordered_refs = Vec::new();
            let mut push_ref = |r: String| {
                if refs.insert(r.clone()) {
                    ordered_refs.push(r);
                }
            };
            let mut avatar_refs = HashSet::new();
            let mut conversations_by_ref: HashMap<String, HashSet<String>> = HashMap::new();
            let mut moves_by_ref: HashMap<String, HashSet<String>> = HashMap::new();

            let (attachment_rows, next_cursor) = {
                let conn = db.sqlite_conn();
                let mut stmt = conn
                    .prepare(
                        "SELECT ma.content_sha, ma.filename, ma.mime_type, i.conversation_id, ma.rowid
                         FROM message_attachments ma
                         LEFT JOIN items i ON i.id = ma.message_id
                         WHERE ma.rowid < ?2 AND ma.content_sha IS NOT NULL AND trim(ma.content_sha) != ''
                         ORDER BY ma.rowid DESC
                         LIMIT ?1",
                    )
                    .map_err(|e| SqliteError::Other(format!("message_attachments blob query: {e}")))?;
                let page = stmt
                    .query_map([RECENT_ATTACHMENT_SCAN_LIMIT, cursor], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let next = if page.len() == RECENT_ATTACHMENT_SCAN_LIMIT as usize {
                    page.last().map(|r| r.4).unwrap_or(i64::MAX)
                } else {
                    i64::MAX
                };
                (page, next)
            };
            for (sha, filename, mime_type, conv_id, _) in attachment_rows {
                let sha = sha.trim().to_ascii_lowercase();
                if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let reference =
                        attachment_reference(&sha, filename.as_deref(), mime_type.as_deref());
                    if is_valid_content_reference(&reference) {
                        push_ref(reference.clone());
                        if let Some(cid) = conv_id.filter(|s| !s.is_empty()) {
                            conversations_by_ref
                                .entry(reference)
                                .or_default()
                                .insert(cid);
                        }
                    }
                }
            }

            if include_ancillary {
                for (move_id, raw) in db.move_content_refs()? {
                    if let Some((sha, ext)) = parse_content_ref(&raw) {
                        let reference = format!("{sha}.{ext}");
                        push_ref(reference.clone());
                        if !move_id.is_empty() {
                            moves_by_ref.entry(reference).or_default().insert(move_id);
                        }
                    }
                }
                for raw in db.ancillary_content_refs()? {
                    if let Some((sha, ext)) = parse_content_ref(&raw) {
                        push_ref(format!("{sha}.{ext}"));
                    }
                }
                let conn = db.sqlite_conn();
                let mut avatars = Vec::new();
                for sql in [
                    "SELECT avatar_ref FROM agents WHERE avatar_ref IS NOT NULL",
                    "SELECT display_avatar_ref FROM agent_loadouts WHERE display_avatar_ref IS NOT NULL",
                    "SELECT value FROM app_config WHERE key = 'user.avatar_ref' OR key LIKE 'entity.avatar.%'",
                ] {
                    if let Ok(mut stmt) = conn.prepare(sql)
                        && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0))
                    {
                        for row in rows {
                            avatars.push(row?);
                        }
                    }
                }
                for avatar in avatars {
                    if let Some((sha, ext)) = parse_content_ref(&avatar) {
                        let reference = format!("{sha}.{ext}");
                        avatar_refs.insert(reference.clone());
                        push_ref(reference);
                    }
                }
            }

            let missing: Vec<_> = ordered_refs
                .into_iter()
                .filter(|r| !exists(&root_clone, r).unwrap_or(false))
                .collect();
            Ok((
                missing,
                avatar_refs,
                conversations_by_ref,
                moves_by_ref,
                next_cursor,
            ))
        })
        .await;

    let Ok(Ok((missing, avatar_refs, conversations_by_ref, moves_by_ref, next_cursor))) =
        missing_info
    else {
        return false;
    };
    *older_than = next_cursor;
    let has_more_pages = next_cursor != i64::MAX;
    if missing.is_empty() {
        return has_more_pages;
    }

    let peers = Arc::new(peers);
    let avatar_refs = Arc::new(avatar_refs);
    let conversations_by_ref = Arc::new(conversations_by_ref);
    let moves_by_ref = Arc::new(moves_by_ref);
    let data_root_buf = data_root.to_path_buf();
    let avatar_event_emitted = Arc::new(AtomicBool::new(false));

    futures::stream::iter(missing)
        .for_each_concurrent(Some(MAX_CONCURRENT_BLOB_FETCHES), |reference| {
            let peers = Arc::clone(&peers);
            let avatar_refs = Arc::clone(&avatar_refs);
            let conversations_by_ref = Arc::clone(&conversations_by_ref);
            let moves_by_ref = Arc::clone(&moves_by_ref);
            let data_root_buf = data_root_buf.clone();
            let avatar_event_emitted = Arc::clone(&avatar_event_emitted);
            let graph = graph.clone();
            async move {
                let is_avatar = avatar_refs.contains(&reference);
                if ensure_blob(&data_root_buf, &reference, &peers)
                    .await
                    .is_ok()
                {
                    if is_avatar && !avatar_event_emitted.swap(true, Ordering::AcqRel) {
                        graph.on_avatar_blobs_hydrated();
                    }
                    if let Some(conv_ids) = conversations_by_ref.get(&reference) {
                        for conversation_id in conv_ids {
                            graph.on_conversation_blob_hydrated(conversation_id);
                        }
                    }
                    if let Some(move_ids) = moves_by_ref.get(&reference) {
                        for move_id in move_ids {
                            graph.on_move_blob_hydrated(move_id);
                        }
                    }
                }
            }
        })
        .await;
    has_more_pages
}
