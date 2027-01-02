//! Process-wide mesh runtime state (`MeshContext`), candidate roster, and peer URL resolution.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, Semaphore};

use crate::device_identity::DeviceIdentityHandle;
pub use crate::roster::{
    CandidatePeer, MeshLinkStatus, candidate_device_id, decode_sec1, feed_candidates,
    local_endpoints,
};
use crate::sqlite::SqliteError;
use crate::{DeviceId, HeadPublisher, NodeClock, OrderKey};

pub struct MeshContext {
    pub identity: DeviceIdentityHandle,
    pub clock: NodeClock,
    pub head: HeadPublisher,
    pub candidates: Mutex<Vec<CandidatePeer>>,
    pub candidates_changed: Notify,
    pub vouched_keys: Mutex<HashMap<DeviceId, [u8; 33]>>,
    pub links: Mutex<HashMap<DeviceId, MeshLinkStatus>>,
    port: AtomicU16,
    pub sessions: Mutex<HashMap<DeviceId, serde_json::Value>>,
    pub apply_gate: Semaphore,
    pub trellis_sweep_landed: Arc<AtomicBool>,
    trellis_reconcile_requested: AtomicBool,
    row_reconcile_requested: AtomicBool,
    row_reconcile_changed: Notify,
    pub pages_changed: Notify,
    pages_backoff_reset: AtomicBool,
    pub content_blobs_changed: Notify,
    pub feed_reconcile_lock: Mutex<()>,
    account_feed_reconciled: AtomicBool,
    pub post_feed_materialize_lock: tokio::sync::Mutex<()>,
    post_feed_materialized_tx: tokio::sync::watch::Sender<bool>,
    post_feed_materialized_rx: tokio::sync::watch::Receiver<bool>,
    party_wake_conversations: Mutex<HashSet<String>>,
    pending_mesh_wake_claims: Mutex<HashMap<String, PendingMeshPartyWake>>,
    pub party_wakes_changed: Notify,
    /// Number of live drains currently catching up on a peer backlog. While
    /// non-zero, the host coalesces WAL checkpoints and file-sync scans so a
    /// multi-page catch-up folds its WAL once instead of once per row batch.
    catchup_drains: AtomicUsize,
}

#[derive(Debug, Clone)]
pub struct PendingMeshPartyWake {
    pub item_id: String,
    pub sequence_number: i64,
    pub party_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagesKick {
    NewLink,
    Drain,
}

impl MeshContext {
    pub fn new(identity: DeviceIdentityHandle) -> Self {
        let clock = NodeClock::new(&identity.device_id());
        let head = HeadPublisher::new(OrderKey::MIN);
        let (post_feed_materialized_tx, post_feed_materialized_rx) =
            tokio::sync::watch::channel(false);
        Self {
            identity,
            clock,
            head,
            candidates: Mutex::new(Vec::new()),
            candidates_changed: Notify::new(),
            vouched_keys: Mutex::new(HashMap::new()),
            links: Mutex::new(HashMap::new()),
            port: AtomicU16::new(0),
            sessions: Mutex::new(HashMap::new()),
            apply_gate: Semaphore::new(1),
            trellis_sweep_landed: Arc::new(AtomicBool::new(false)),
            trellis_reconcile_requested: AtomicBool::new(true),
            row_reconcile_requested: AtomicBool::new(true),
            row_reconcile_changed: Notify::new(),
            pages_changed: Notify::new(),
            pages_backoff_reset: AtomicBool::new(false),
            content_blobs_changed: Notify::new(),
            feed_reconcile_lock: Mutex::new(()),
            account_feed_reconciled: AtomicBool::new(false),
            post_feed_materialize_lock: tokio::sync::Mutex::new(()),
            post_feed_materialized_tx,
            post_feed_materialized_rx,
            party_wake_conversations: Mutex::new(HashSet::new()),
            pending_mesh_wake_claims: Mutex::new(HashMap::new()),
            party_wakes_changed: Notify::new(),
            catchup_drains: AtomicUsize::new(0),
        }
    }
}

impl MeshContext {
    pub fn queue_party_wake(&self, conversation_id: &str) {
        let trimmed = conversation_id.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut pending) = self.party_wake_conversations.lock() {
            pending.insert(trimmed.to_string());
        }
        self.party_wakes_changed.notify_one();
    }

    pub fn queue_startup_party_wakes<I>(&self, conversation_ids: I) -> usize
    where
        I: IntoIterator<Item = String>,
    {
        let mut count = 0usize;
        if let Ok(mut pending) = self.party_wake_conversations.lock() {
            for conversation_id in conversation_ids {
                let trimmed = conversation_id.trim();
                if trimmed.is_empty() {
                    continue;
                }
                pending.insert(trimmed.to_string());
                count += 1;
            }
        }
        if count > 0 {
            self.party_wakes_changed.notify_one();
        }
        count
    }

    pub fn requeue_party_wakes(&self, items: Vec<String>) {
        if items.is_empty() {
            return;
        }
        if let Ok(mut pending) = self.party_wake_conversations.lock() {
            for conversation_id in items {
                let trimmed = conversation_id.trim();
                if !trimmed.is_empty() {
                    pending.insert(trimmed.to_string());
                }
            }
        }
    }

    pub fn take_party_wakes(&self) -> Vec<String> {
        self.party_wake_conversations
            .lock()
            .map(|mut pending| pending.drain().collect())
            .unwrap_or_default()
    }

    pub fn stage_pending_mesh_wake(&self, conversation_id: &str, wake: PendingMeshPartyWake) {
        if let Ok(mut staged) = self.pending_mesh_wake_claims.lock() {
            staged.insert(conversation_id.to_string(), wake);
        }
    }

    pub fn take_pending_mesh_wake_for_item(
        &self,
        conversation_id: &str,
        item_id: &str,
    ) -> Option<PendingMeshPartyWake> {
        let mut staged = self.pending_mesh_wake_claims.lock().ok()?;
        if staged
            .get(conversation_id)
            .is_some_and(|pending| pending.item_id == item_id)
        {
            staged.remove(conversation_id)
        } else {
            None
        }
    }

    pub fn clear_pending_mesh_wake(&self, conversation_id: &str) {
        if let Ok(mut staged) = self.pending_mesh_wake_claims.lock() {
            staged.remove(conversation_id);
        }
    }

    pub fn clear_pending_mesh_wake_for_item(&self, conversation_id: &str, item_id: &str) -> bool {
        let Ok(mut staged) = self.pending_mesh_wake_claims.lock() else {
            return false;
        };
        if staged
            .get(conversation_id)
            .is_some_and(|pending| pending.item_id == item_id)
        {
            staged.remove(conversation_id);
            true
        } else {
            false
        }
    }

    pub fn is_account_feed_reconciled(&self) -> bool {
        self.account_feed_reconciled.load(Ordering::Acquire)
    }

    pub fn set_account_feed_reconciled(&self, reconciled: bool) {
        self.account_feed_reconciled
            .store(reconciled, Ordering::Release);
    }

    pub fn is_post_feed_materialized(&self) -> bool {
        *self.post_feed_materialized_tx.borrow()
    }

    pub fn subscribe_post_feed_materialized(&self) -> tokio::sync::watch::Receiver<bool> {
        self.post_feed_materialized_rx.clone()
    }

    pub fn mark_post_feed_materialized(&self) -> bool {
        let was = *self.post_feed_materialized_tx.borrow();
        let _ = self.post_feed_materialized_tx.send(true);
        !was
    }

    pub fn kick_pages(&self, kick: PagesKick) {
        if kick == PagesKick::NewLink {
            self.pages_backoff_reset.store(true, Ordering::Release);
        }
        self.pages_changed.notify_one();
    }

    pub fn take_pages_backoff_reset(&self) -> bool {
        self.pages_backoff_reset.swap(false, Ordering::AcqRel)
    }

    pub fn kick_content_blobs(&self) {
        self.content_blobs_changed.notify_one();
    }

    pub fn peer_base_urls(&self, prefer: &[DeviceId]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |url: &str| {
            let url = url.trim_end_matches('/');
            if !url.is_empty() && !out.iter().any(|known| known == url) {
                out.push(url.to_string());
            }
        };
        let links: Vec<(DeviceId, String)> = self
            .links
            .lock()
            .map(|links| {
                links
                    .iter()
                    .filter(|(_, status)| status.registered)
                    .map(|(peer, status)| (*peer, status.base_url.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for wanted in prefer {
            for (peer, url) in &links {
                if peer == wanted {
                    push(url);
                }
            }
        }
        let mut rest: Vec<&(DeviceId, String)> = links
            .iter()
            .filter(|(peer, _)| !prefer.contains(peer))
            .collect();
        rest.sort_by_key(|(peer, _)| peer.to_hex());
        for (_, url) in rest {
            push(url);
        }
        out
    }

    pub fn request_trellis_reconcile(&self) {
        self.trellis_reconcile_requested
            .store(true, Ordering::Release);
    }

    pub fn take_trellis_reconcile_request(&self) -> bool {
        self.trellis_reconcile_requested
            .swap(false, Ordering::AcqRel)
    }

    pub fn request_row_reconcile(&self) {
        if !self.row_reconcile_requested.swap(true, Ordering::AcqRel) {
            self.row_reconcile_changed.notify_one();
        }
    }

    /// Enter mesh catch-up mode while a drain applies a multi-page backlog.
    /// Host maintenance (WAL checkpoints, file-sync flushes) reads this signal
    /// to coalesce its passes until the backlog settles.
    pub fn begin_catchup(&self) {
        self.catchup_drains.fetch_add(1, Ordering::AcqRel);
    }

    /// Leave mesh catch-up mode. Saturates at zero so an unbalanced shutdown
    /// path can never wrap the counter into a permanent catch-up state.
    pub fn end_catchup(&self) {
        let mut current = self.catchup_drains.load(Ordering::Acquire);
        while current > 0 {
            match self.catchup_drains.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    /// True while any mesh drain is applying a catch-up backlog.
    pub fn is_catchup_active(&self) -> bool {
        self.catchup_drains.load(Ordering::Acquire) > 0
    }

    pub fn take_row_reconcile_request(&self) -> bool {
        self.row_reconcile_requested.swap(false, Ordering::AcqRel)
    }

    pub fn notify_row_projection_drained(&self) {
        self.row_reconcile_changed.notify_one();
    }

    pub async fn wait_for_row_reconcile_change(&self, safety_timeout: Duration) {
        tokio::select! {
            _ = self.row_reconcile_changed.notified() => {}
            _ = tokio::time::sleep(safety_timeout) => {}
        }
    }

    pub fn publish_bound_port(&self, port: u16) {
        debug_assert_ne!(port, 0, "a bound listener must publish a real port");
        self.port.store(port, Ordering::Release);
    }

    pub fn bound_port(&self) -> Option<u16> {
        match self.port.load(Ordering::Acquire) {
            0 => None,
            port => Some(port),
        }
    }

    pub fn publish_roster(
        &self,
        candidates: Vec<CandidatePeer>,
        revocable: &[String],
    ) -> Result<(), SqliteError> {
        {
            let mut current_candidates = self
                .candidates
                .lock()
                .map_err(|_| SqliteError::Busy("database is locked: candidates".into()))?;
            *current_candidates = candidates;
        }
        let mut current_vouches = self
            .vouched_keys
            .lock()
            .map_err(|_| SqliteError::Busy("database is locked: vouches".into()))?;
        for device_id in revocable {
            if let Ok(peer) = DeviceId::from_hex(device_id) {
                current_vouches.remove(&peer);
                if let Ok(mut links) = self.links.lock() {
                    links.remove(&peer);
                }
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(&peer);
                }
            }
        }
        Ok(())
    }
}

pub fn parse_seen_at(last_seen_at: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(last_seen_at)
        .or_else(|_| chrono::DateTime::parse_from_str(last_seen_at, "%Y-%m-%d %H:%M:%S%.f%#z"))
        .ok()
        .map(|seen| seen.with_timezone(&chrono::Utc))
}

pub fn seen_recently(last_seen_at: &str) -> bool {
    parse_seen_at(last_seen_at)
        .is_some_and(|seen| chrono::Utc::now() - seen <= chrono::Duration::minutes(10))
}

pub fn content_peer_base_urls(mesh: Option<&MeshContext>) -> Vec<String> {
    mesh.map(|m| m.peer_base_urls(&[])).unwrap_or_default()
}
