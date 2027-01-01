#![cfg(feature = "node-host")]

use proxy_node_server::mesh_sync::{
    Column, KeyField, Mutation, NodeRowStore, ProxyDbOp, ProxyDbOpExt, RowSyncHost, Scalar,
    store_id,
};
use proxy_node_server::sqlite::{SqliteError, oplog_db};
use proxy_node_server::{
    DeviceIdentity, ENVELOPE_VERSION, Hlc, OpBody, OpContext, SignedOp, Store,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{cell::Cell, time::Duration};

struct Peer {
    db: Connection,
    closes: Cell<usize>,
    stats_refreshes: Cell<usize>,
}

impl Peer {
    fn store() -> NodeRowStore<Self> {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE external_row_id_aliases(table_name TEXT, legacy_id TEXT, canonical_id TEXT, PRIMARY KEY(table_name,legacy_id));
            CREATE TABLE external_row_replay_queue(replay_id INTEGER PRIMARY KEY,op_id BLOB UNIQUE,envelope BLOB,origin INTEGER,attempts INTEGER,state TEXT,retry_at INTEGER,last_error TEXT,queued_at TEXT,updated_at TEXT);
            CREATE INDEX idx_external_row_replay_state ON external_row_replay_queue(state,replay_id);
            CREATE INDEX idx_external_row_replay_pending ON external_row_replay_queue(retry_at,replay_id) WHERE state='pending';
            CREATE TABLE external_row_pending_wakes(wake_id INTEGER PRIMARY KEY,table_name TEXT,row_id TEXT,after_op_id BLOB,queued_at TEXT,UNIQUE(table_name,row_id));").unwrap();
        db.execute_batch("ATTACH ':memory:' AS oplog_db; CREATE TABLE conversations(id TEXT PRIMARY KEY,kind TEXT,title TEXT,metadata TEXT,archived INTEGER); CREATE TABLE sequences(conversation_id TEXT);").unwrap();
        oplog_db::ensure_oplog_db_schema(&db).unwrap();
        NodeRowStore::new(Self {
            db,
            closes: Cell::default(),
            stats_refreshes: Cell::default(),
        })
    }
    fn image(&self) -> (String, String, Option<String>, i64) {
        self.db
            .query_row(
                "SELECT kind,title,metadata,archived FROM conversations WHERE id='child'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
    }
}

impl RowSyncHost for Peer {
    type CloseGuard = ();
    fn admit_sharing_decision(&self, _: &SignedOp, _: &ProxyDbOp) -> Result<(), SqliteError> {
        Err(SqliteError::InvalidArgument(
            "Sharing decisions require a trusted account device".into(),
        ))
    }
    fn sqlite_conn(&self) -> &Connection {
        &self.db
    }
    fn with_immediate_transaction<T>(
        &self,
        _: &'static str,
        work: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        let tx = self.db.unchecked_transaction()?;
        let result = work()?;
        tx.commit()?;
        Ok(result)
    }
    fn with_immediate_transaction_timeout<T>(
        &self,
        label: &'static str,
        _: Duration,
        work: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        self.with_immediate_transaction(label, work)
    }
    fn is_replicated_app_config_key(&self, _: &str) -> bool {
        false
    }
    fn on_party_file_written_in_txn(
        &self,
        _: &Connection,
        _: &str,
        _: &str,
        _: bool,
    ) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn on_row_written_in_txn(
        &self,
        _: &ProxyDbOp,
        conversation: Option<&str>,
    ) -> Result<(), SqliteError> {
        if conversation == Some("child") {
            self.stats_refreshes.set(self.stats_refreshes.get() + 1);
        }
        Ok(())
    }
    fn prepare_conversation_close(&self, _: &str) -> Result<(), String> {
        self.closes.set(self.closes.get() + 1);
        Ok(())
    }
    fn release_conversation_close(&self, _: &()) {}
    fn is_conversation_closing(&self, _: &str) -> bool {
        false
    }
    fn request_row_reconcile(&self) {}
    fn after_row_committed(&self, _: &ProxyDbOp) {}
    fn notify_thread_updated(&self, _: &str) {}
    fn get_app_config(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn set_app_config(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn delete_app_config(&self, _: &str) -> Result<(), SqliteError> {
        unreachable!()
    }
}

fn upsert(kind: &str, title: &str, metadata: Value, archived: i64) -> Mutation {
    let columns = [
        ("id", Scalar::Text("child".into())),
        ("kind", Scalar::Text(kind.into())),
        ("title", Scalar::Text(title.into())),
        (
            "metadata",
            if metadata.is_null() {
                Scalar::Null
            } else {
                Scalar::Text(metadata.to_string())
            },
        ),
        ("archived", Scalar::Int(archived)),
    ]
    .into_iter()
    .map(|(name, value)| Column {
        name: name.into(),
        value,
    })
    .collect();
    Mutation::Upsert { columns }
}

fn seal(identity: &DeviceIdentity, hlc: u64, mutation: Mutation) -> SignedOp {
    let op = ProxyDbOp {
        table: "conversations".into(),
        key: vec![KeyField {
            col: "id".into(),
            val: Scalar::Text("child".into()),
        }],
        mutation,
    };
    SignedOp::seal(
        OpBody {
            v: ENVELOPE_VERSION,
            hlc: Hlc(hlc),
            device: identity.device_id(),
            store: store_id(),
            payload: op.encode().unwrap(),
        },
        identity,
    )
    .unwrap()
}

#[test]
fn signed_party_edits_survive_reordering_partial_images_and_stubs() {
    let identity = DeviceIdentity::generate();
    let config = |rev| json!({"party_dispatch":{"format_config_id":"forum","revision":rev},"party_format":{"id":"forum"},"party_id":"standing"});
    let ops = [
        seal(&identity, 10, upsert("party", "First", config(1), 0)),
        seal(&identity, 20, upsert("party", "Second", config(2), 0)),
        seal(
            &identity,
            30,
            upsert("direct", "Started Party", Value::Null, 1),
        ),
        seal(
            &identity,
            40,
            upsert("party", "Edited", json!({"summary":"finished"}), 0),
        ),
    ];
    for order in [[0, 1, 2, 3], [2, 0, 3, 1], [3, 2, 1, 0], [1, 3, 0, 2]] {
        for direct_apply in [false, true] {
            let mut peer = Peer::store();
            for index in order {
                let op = &ops[index];
                let closes = peer.inner().closes.get();
                if direct_apply {
                    peer.apply(
                        OpContext {
                            op_id: op.id,
                            order_key: op.order_key(),
                            hlc: op.body.hlc,
                            device: &op.body.device,
                        },
                        ProxyDbOp::decode(&op.body.payload).unwrap(),
                    )
                    .unwrap();
                } else {
                    assert!(peer.apply_remote(op).unwrap());
                }
                if index == 2 && index != order[0] {
                    assert_eq!(peer.inner().closes.get(), closes);
                }
            }
            let (kind, title, metadata, archived) = peer.inner().image();
            let metadata: Value = serde_json::from_str(&metadata.unwrap()).unwrap();
            assert_eq!(
                (kind.as_str(), title.as_str(), archived),
                ("party", "Edited", 0)
            );
            assert_eq!(
                metadata,
                json!({"summary":"finished","party_dispatch":{"format_config_id":"forum","revision":2},"party_format":{"id":"forum"},"party_id":"standing"})
            );
        }
    }
}

#[path = "conversation_projection/rebuild.rs"]
mod rebuild;

#[test]
fn a_tombstone_separates_party_and_direct_lifetimes() {
    let identity = DeviceIdentity::generate();
    let ops = [
        seal(
            &identity,
            10,
            upsert("party", "First", json!({"party_id":"old"}), 0),
        ),
        seal(&identity, 20, Mutation::Delete),
        seal(&identity, 30, upsert("direct", "New", Value::Null, 0)),
    ];
    for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
        let mut peer = Peer::store();
        for index in order {
            peer.apply_remote(&ops[index]).unwrap();
        }
        peer.drain_pending_wake_batch(32, Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            peer.inner().image(),
            ("direct".into(), "New".into(), None, 0),
            "arrival order {order:?}"
        );
    }
}

#[test]
fn compacted_direct_head_does_not_cover_an_unseen_party_edit() {
    let identity = DeviceIdentity::generate();
    let mut peer = Peer::store();
    let stub = seal(
        &identity,
        30,
        upsert("direct", "Started Party", Value::Null, 0),
    );
    peer.apply_remote(&stub).unwrap();
    peer.inner()
        .db
        .execute(
            "DELETE FROM oplog_db.oplog WHERE op_id=?",
            [stub.id.as_bytes().as_slice()],
        )
        .unwrap();
    for (hlc, title) in [(10, "Original"), (20, "Edited")] {
        peer.apply_remote(&seal(
            &identity,
            hlc,
            upsert("party", title, json!({"party_id":"standing"}), 0),
        ))
        .unwrap();
        assert_eq!(peer.inner().image().1, title);
    }
}

#[test]
fn first_apply_after_upgrade_preserves_a_local_party_over_a_legacy_direct_head() {
    let identity = DeviceIdentity::generate();
    let mut peer = Peer::store();
    peer.apply_remote(&seal(
        &identity,
        20,
        upsert("direct", "Started Party", Value::Null, 0),
    ))
    .unwrap();
    peer.inner().db.execute_batch(
        "DELETE FROM oplog_db.conversation_images;
         UPDATE conversations SET kind='party', title='Local party', metadata='{}' WHERE id='child'",
    ).unwrap();
    peer.apply_remote(&seal(
        &identity,
        30,
        upsert("direct", "Started Party", Value::Null, 1),
    ))
    .unwrap();
    assert_eq!(
        peer.inner().image(),
        ("party".into(), "Local party".into(), Some("{}".into()), 0)
    );
    assert_eq!(peer.inner().closes.get(), 0);
}

#[test]
fn projected_writes_preserve_transcript_stats_and_true_deletes_cascade() {
    use proxy_node_server::mesh_sync::emit::{read_row_image, upsert_covered_by_newest};

    let author = DeviceIdentity::generate();
    let mut peer = Peer::store();
    peer.inner().db.execute_batch("ALTER TABLE conversations ADD COLUMN message_count INTEGER DEFAULT 0;
        ALTER TABLE conversations ADD COLUMN parent_id TEXT REFERENCES conversations(id) ON DELETE CASCADE;
        DROP TABLE sequences; CREATE TABLE sequences(conversation_id TEXT REFERENCES conversations(id) ON DELETE CASCADE);").unwrap();
    let image = |kind, title, parent| {
        let Mutation::Upsert { mut columns } = upsert(kind, title, Value::Null, 0) else {
            unreachable!()
        };
        columns.push(Column {
            name: "message_count".into(),
            value: Scalar::Int(0),
        });
        columns.push(Column {
            name: "parent_id".into(),
            value: parent,
        });
        Mutation::Upsert { columns }
    };
    let party = seal(&author, 10, image("party", "Original", Scalar::Null));
    let direct = seal(
        &author,
        30,
        image("direct", "New thread", Scalar::Text("late-parent".into())),
    );
    assert_eq!(peer.apply_remote_batch(&[&party, &direct]).unwrap(), 2);
    let db = &peer.inner().db;
    db.execute_batch("INSERT INTO sequences VALUES ('child'); UPDATE conversations SET message_count=1 WHERE id='child'").unwrap();
    let covered = || {
        let live = read_row_image(db, "conversations", "id", "child")
            .unwrap()
            .unwrap();
        upsert_covered_by_newest(db, "conversations", &[("id", "child")], &live).unwrap()
    };
    assert!(covered());
    db.execute(
        "UPDATE conversations SET title='Local edit' WHERE id='child'",
        [],
    )
    .unwrap();
    assert!(!covered());
    assert!(
        peer.apply_remote(&seal(&author, 20, Mutation::Delete))
            .unwrap()
    );
    assert_eq!(peer.inner().image().1, "New thread");
    let sequence_count = |peer: &Peer| {
        peer.db
            .query_row("SELECT count(*) FROM sequences", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(sequence_count(peer.inner()), 1);
    assert_eq!(
        peer.inner().stats_refreshes.get(),
        1,
        "materialized upsert needs transcript stats"
    );
    assert!(
        peer.apply_remote(&seal(&author, 40, Mutation::Delete))
            .unwrap()
    );
    assert_eq!(sequence_count(peer.inner()), 0);
    assert_eq!(peer.inner().closes.get(), 1);
}

#[test]
fn unrelated_writes_do_not_access_conversation_state() {
    let identity = DeviceIdentity::generate();
    let mut peer = Peer::store();
    peer.inner().db.execute_batch("DROP TABLE conversations; DROP TABLE oplog_db.conversation_images; CREATE TABLE worksite_metadata(worksite_id TEXT PRIMARY KEY,state INTEGER)").unwrap();
    for index in 1..=1024 {
        let id = Scalar::Text(index.to_string());
        let op = ProxyDbOp {
            table: "worksite_metadata".into(),
            key: vec![KeyField {
                col: "worksite_id".into(),
                val: id.clone(),
            }],
            mutation: Mutation::Upsert {
                columns: vec![
                    Column {
                        name: "worksite_id".into(),
                        value: id,
                    },
                    Column {
                        name: "state".into(),
                        value: Scalar::Int(index),
                    },
                ],
            },
        };
        let signed = SignedOp::seal(
            OpBody {
                v: ENVELOPE_VERSION,
                hlc: Hlc(index as u64),
                device: identity.device_id(),
                store: store_id(),
                payload: op.encode().unwrap(),
            },
            &identity,
        )
        .unwrap();
        assert!(peer.apply_remote(&signed).unwrap());
    }
    assert_eq!(
        peer.inner()
            .db
            .query_row("SELECT COUNT(*) FROM worksite_metadata", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1024
    );
}
