//! Multi-device mesh replication engine: SQLite row LWW store, projection tickets,
//! byte-bounded replay, natural-key twin resolution, op emission, retention, and
//! `.proxy.ing` presence probing.

pub(crate) mod conversation_image;
pub mod emit;
pub mod natural_keys;
pub mod op;
pub mod oplog;
pub mod oplog_heads;
pub mod presence;
pub mod retention;
pub mod store;
pub mod subagent;

pub use emit::{
    EXCLUDE_NONE, OpBatch, delete_covered_by_newest, device_local_columns, emit, image_matches,
    material_image_matches, read_row_image, read_row_image_keyed, strip_device_local_columns,
    upsert_covered_by_newest, volatile_columns,
};
pub use op::{
    Column, KeyField, Mutation, ORIGIN_LOCAL, ORIGIN_REMOTE, ProxyDbOp, ProxyDbOpExt, RowOp,
    STORE_ID, Scalar, ScalarSqlExt, is_valid_ident, row_pk_of, store_id,
};
pub use presence::ProxyIngPresence;
pub use retention::{
    CompactionBounds, CompactionCycleState, CompactionPolicy, CompactionReport,
    DEFAULT_RETENTION_HORIZON, OplogCompaction, PEER_ACK_TTL_SECS_KEY, RETENTION_HORIZON_SECS_KEY,
    TRELLIS_STORE_ID, compact_all_stores, compact_oplog, compact_oplog_cycle_step, compact_store,
    compaction_watermark, configured_retention_horizon,
};
pub use store::{LegacyPendingBatch, NodeRowStore, PendingWakeBatch, RowSyncHost};

pub mod app_config_sql;
pub mod context;
pub mod device_book;
pub mod host;
pub mod machines;
pub mod party_files;
pub mod pull_policy;
pub mod reconcile_rows;
pub mod roster;

pub use context::{
    CandidatePeer, MeshContext, MeshLinkStatus, PagesKick, PendingMeshPartyWake,
    candidate_device_id, content_peer_base_urls, decode_sec1, feed_candidates, local_endpoints,
    parse_seen_at, seen_recently,
};
pub use device_book::{
    NodeDeviceBook, learn_attested_devices, learn_devices, load_registry, load_registry_for_peer,
};
pub use host::{MeshDbHost, MeshPoolHost, PartyTargetSpec};
pub use pull_policy::{
    admit_device_key, codex_subscription_sharing_allowed, endpoint_has_confidential_transport,
    is_production_root, mesh_allowed, mesh_isolated, parse_mesh_peers, register_peer,
    registry_heartbeat_allowed,
};
pub use reconcile_rows::{
    RESTORE_BACKFILL_MARKER_KEY, ROW_RECONCILE_CURSOR_KEY, ROW_RECONCILE_REPAIR_VERSION,
    ROW_RECONCILE_VERSION_KEY, RowSweep, RowSweepStep, TRUST_SUSPENDED, note_peer_drained,
    reconcile_rows, reconcile_rows_pooled, reconcile_rows_pooled_step, restore_backfill_gate_open,
    row_reconcile_complete,
};

pub mod coverage;

pub mod fire;

pub mod pull;

pub mod thread_control;
