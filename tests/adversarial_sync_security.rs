use proxy_node_server::content_store::storage;
use proxy_node_server::mesh_sync::{
    NodeRowStore, RowSyncHost, reconcile_rows::remote_write_allowed_kind,
};
use proxy_node_server::sqlite::{SqliteError, oplog_db, rows::write_row};
use proxy_node_server::{
    Column, DeviceIdentity, ENVELOPE_VERSION, Hlc, KeyField, Mutation, OpBody, ProxyDbOp, Scalar,
    SignedOp, row_store_id,
};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::time::{Duration, Instant};

struct Database(Connection);

impl RowSyncHost for Database {
    type CloseGuard = ();

    fn admit_sharing_decision(&self, _: &SignedOp, _: &ProxyDbOp) -> Result<(), SqliteError> {
        Err(SqliteError::InvalidArgument(
            "Sharing decisions require a trusted account device".into(),
        ))
    }
    fn sqlite_conn(&self) -> &Connection {
        &self.0
    }
    fn with_immediate_transaction<T>(
        &self,
        _: &'static str,
        write: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        let transaction = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let result = write()?;
        transaction.commit()?;
        Ok(result)
    }
    fn with_immediate_transaction_timeout<T>(
        &self,
        label: &'static str,
        timeout: Duration,
        write: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        self.0.busy_timeout(timeout)?;
        self.with_immediate_transaction(label, write)
    }
    fn is_replicated_app_config_key(&self, key: &str) -> bool {
        key == "user.avatar_ref" || key.starts_with("entity.avatar.")
    }
    fn on_row_written_in_txn(&self, op: &ProxyDbOp, _: Option<&str>) -> Result<(), SqliteError> {
        self.0
            .execute("INSERT INTO notifications VALUES (?1)", [&op.table])?;
        Ok(())
    }
    fn after_row_committed(&self, op: &ProxyDbOp) {
        assert!(self.0.is_autocommit());
        assert!(remote_write_allowed_kind(
            &op.table,
            matches!(op.mutation, Mutation::Delete)
        ));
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
    fn is_conversation_closing(&self, _: &str) -> bool {
        false
    }
    fn prepare_conversation_close(&self, _: &str) -> Result<(), String> {
        unreachable!()
    }
    fn release_conversation_close(&self, _: &()) {
        unreachable!()
    }
    fn request_row_reconcile(&self) {
        unreachable!()
    }
    fn notify_thread_updated(&self, _: &str) {
        assert!(self.0.is_autocommit());
    }
    fn get_app_config(&self, _: &str) -> Result<Option<String>, SqliteError> {
        unreachable!()
    }
    fn set_app_config(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn delete_app_config(&self, _: &str) -> Result<(), SqliteError> {
        unreachable!()
    }
}

fn row(table: &str, key: &[(&str, &str)], data: &[(&str, &str)]) -> ProxyDbOp {
    ProxyDbOp {
        table: table.into(),
        key: key
            .iter()
            .map(|(name, value)| KeyField {
                col: (*name).into(),
                val: Scalar::Text((*value).into()),
            })
            .collect(),
        mutation: Mutation::Upsert {
            columns: key
                .iter()
                .chain(data)
                .map(|(name, value)| Column {
                    name: (*name).into(),
                    value: Scalar::Text((*value).into()),
                })
                .collect(),
        },
    }
}

fn seal(identity: &DeviceIdentity, clock: u64, op: &ProxyDbOp) -> SignedOp {
    SignedOp::seal(
        OpBody {
            v: ENVELOPE_VERSION,
            hlc: Hlc(clock),
            device: identity.device_id(),
            store: row_store_id(),
            payload: op.encode_bytes().unwrap(),
        },
        identity,
    )
    .unwrap()
}

fn metadata(id: &str, state: &str) -> ProxyDbOp {
    row(
        "worksite_metadata",
        &[("worksite_id", id)],
        &[("state", state)],
    )
}

fn store(directory: &std::path::Path) -> NodeRowStore<Database> {
    let connection = Connection::open(directory.join("rows.db")).unwrap();
    oplog_db::attach_oplog_db(&connection, &directory.join("oplog.db")).unwrap();
    oplog_db::ensure_oplog_db_schema(&connection).unwrap();
    connection.execute_batch("PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS worksite_metadata (worksite_id TEXT PRIMARY KEY, state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS worksites (id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS notifications (table_name TEXT);
        CREATE TABLE IF NOT EXISTS external_row_replay_queue (replay_id INTEGER PRIMARY KEY, op_id BLOB UNIQUE, envelope BLOB, origin INTEGER, attempts INTEGER, state TEXT, retry_at INTEGER, last_error TEXT, queued_at TEXT, updated_at TEXT);
        CREATE INDEX IF NOT EXISTS idx_external_row_replay_pending ON external_row_replay_queue(retry_at,replay_id) WHERE state='pending';
        CREATE INDEX IF NOT EXISTS idx_external_row_replay_state ON external_row_replay_queue(state,replay_id);
        CREATE TABLE IF NOT EXISTS external_row_pending_wakes(wake_id INTEGER PRIMARY KEY, table_name TEXT,row_id TEXT,after_op_id BLOB,queued_at TEXT, UNIQUE(table_name,row_id));").unwrap();
    NodeRowStore::try_new(Database(connection)).unwrap()
}

#[test]
fn local_emission_logs_only_portable_avatar_values() {
    use proxy_node_server::mesh_sync::emit::{OpBatch, emit};
    let directory = tempfile::tempdir().unwrap();
    let store = store(directory.path());
    let conn = store.inner().sqlite_conn();
    let identity = DeviceIdentity::generate();
    let clock = proxy_node_server::NodeClock::new(&identity.device_id());
    let reference = format!("proxy://content/{}.png", "a".repeat(64));
    let batch = OpBatch {
        records: vec![
            row(
                "app_config",
                &[("key", "user.avatar_ref")],
                &[("value", "proxy://content/")],
            ),
            row("app_config", &[("key", "theme")], &[("value", &reference)]),
            row(
                "app_config",
                &[("key", "user.avatar_ref")],
                &[("value", &reference)],
            ),
        ],
    };
    emit(conn, &identity, &clock, &batch).unwrap();
    let result: (i64, String, i64) = conn.query_row("SELECT count(*), row_pk, (SELECT count(*) FROM oplog_db.oplog_heads) FROM oplog_db.oplog", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
    assert_eq!(result, (1, "user.avatar_ref".into(), 1));
}

#[test]
fn projection_conflicts_do_not_enter_the_relay_log() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path());
    let index = "CREATE UNIQUE INDEX worksite_state ON worksite_metadata(state)";
    store.inner().sqlite_conn().execute_batch(index).unwrap();
    let identity = DeviceIdentity::generate();
    for (clock, id, state, expected) in [
        (1, "one", "ready", true),
        (2, "two", "ready", false),
        (3, "two", "done", true),
        (1, "two", "ready", false),
    ] {
        let op = seal(&identity, clock, &metadata(id, state));
        assert_eq!(store.apply_remote(&op).unwrap(), expected);
        if !expected {
            assert!(store.stage_slow_remote_projection(&op).unwrap());
            store
                .drain_pending_wake_batch(4, Duration::from_secs(2))
                .unwrap();
        }
        let counts: (i64, i64) = store
            .inner()
            .sqlite_conn()
            .query_row(
                "SELECT (SELECT count(*) FROM oplog_db.oplog WHERE op_id=?1),
                    (SELECT count(*) FROM oplog_db.oplog_heads WHERE op_id=?1)",
                [op.id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (i64::from(expected), i64::from(expected)));
    }
}

#[test]
fn mixed_batch_persists_only_replicated_rows_and_retains_the_latest_identical_image() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path());
    let identity = DeviceIdentity::generate();
    let avatar = format!("proxy://content/{}.png", "a".repeat(64));
    let ops: Vec<_> = (1..=1024)
        .map(|index| {
            let id = index.to_string();
            let op = match index % 4 {
                0 => metadata(&id, "ready"),
                1 => row(
                    ["devices", "worksites", "DEVICES"][(index as usize / 4) % 3],
                    &[("id", &id)],
                    &[],
                ),
                2 => row(
                    "app_config",
                    &[("key", "user.avatar_ref")],
                    &[("value", &avatar)],
                ),
                _ => row(
                    "app_config",
                    &[("key", "editor.font")],
                    &[("value", "system")],
                ),
            };
            seal(&identity, index, &op)
        })
        .collect();
    let refs: Vec<_> = ops.iter().collect();
    let started = Instant::now();
    assert_eq!(store.apply_remote_batch(&refs).unwrap(), 512);
    let elapsed = started.elapsed();
    let connection = store.inner().sqlite_conn();
    let count = |sql| {
        connection
            .query_row(sql, [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(count("SELECT count(*) FROM worksite_metadata"), 256);
    assert_eq!(count("SELECT count(*) FROM app_config"), 1);
    assert_eq!(count("SELECT count(*) FROM devices"), 0);
    assert_eq!(count("SELECT count(*) FROM worksites"), 0);
    assert_eq!(count("SELECT count(*) FROM notifications"), 257);
    assert_eq!(count("SELECT count(*) FROM oplog_db.oplog"), 512);
    assert_eq!(
        count("SELECT count(*) FROM oplog_db.oplog WHERE applied = 1"),
        512
    );
    assert_eq!(
        count("SELECT hlc FROM oplog_db.oplog_heads WHERE table_name = 'app_config'"),
        1022
    );
    eprintln!("1024 row operations, 512 admitted: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    assert_eq!(store.apply_remote_batch(&refs).unwrap(), 0);
    let head = |store: &NodeRowStore<Database>| {
        store.inner().sqlite_conn().query_row(
            "SELECT hlc, op_id FROM oplog_db.oplog_heads WHERE table_name='worksite_metadata' AND row_pk='4'",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        ).unwrap()
    };
    let previous = head(&store);
    let selected = metadata("4", "closed");
    let mut partial = selected.clone();
    if let Mutation::Upsert { columns } = &mut partial.mutation {
        columns.remove(0);
    }
    let mut desynced = selected.clone();
    if let Mutation::Upsert { columns } = &mut desynced.mutation {
        columns[0].value = Scalar::Text("impostor".into());
    }
    let partial = seal(&identity, 1026, &partial);
    let desynced = seal(&identity, 1027, &desynced);
    for forged in [&partial, &desynced] {
        assert!(!store.apply_remote(forged).unwrap());
        assert!(!store.stage_slow_remote_projection(forged).unwrap());
    }
    assert_eq!(head(&store), previous);
    let selected = seal(&identity, 1025, &selected);
    assert!(store.apply_remote(&selected).unwrap());
    assert_eq!(head(&store), (1025, selected.id.as_bytes().to_vec()));
    let connection = store.inner().sqlite_conn();
    assert_eq!(
        connection
            .query_row(
                "SELECT state FROM worksite_metadata WHERE worksite_id='4'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "closed"
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM worksite_metadata WHERE worksite_id='impostor'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    for forged in [&partial, &desynced] {
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM oplog_db.oplog WHERE op_id = ?1",
                    [forged.id.as_bytes().as_slice()],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
}

#[test]
fn sqlite_writer_uses_schema_primary_key_order_and_complete_row_identity() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "CREATE TABLE samples (page TEXT, book TEXT, PRIMARY KEY (book, page)) WITHOUT ROWID;
             CREATE TABLE books (name TEXT PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE pages (label TEXT);
             CREATE TRIGGER catalog BEFORE INSERT ON samples BEGIN
               INSERT INTO books VALUES (NEW.book);
               INSERT INTO pages(rowid,label) VALUES (NEW.page, NEW.book); END;",
        )
        .unwrap();
    let tables = &["samples"];
    let example = row("samples", &[("book", "atlas"), ("page", "1")], &[]);
    assert!(write_row(&connection, &example, tables).unwrap());
    for (book, page) in [("atlas", "2"), ("guide", "1")] {
        let next = row("samples", &[("book", book), ("page", page)], &[]);
        assert!(!write_row(&connection, &next, tables).unwrap());
    }
    let mut incomplete = example.clone();
    incomplete.key.pop();
    let mut reversed = example.clone();
    reversed.key.reverse();
    let mut missing = example.clone();
    missing.key[0].val = Scalar::Null;
    let mut duplicate = example.clone();
    if let Mutation::Upsert { columns } = &mut duplicate.mutation {
        columns.push(columns[0].clone());
    }
    let mut different = example.clone();
    different.key[0].val = Scalar::Text("index".into());
    for invalid in [incomplete, reversed, missing, duplicate, different] {
        assert!(!write_row(&connection, &invalid, tables).unwrap());
    }
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM samples", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn registry_tombstones_apply_without_opening_local_tables_to_replication() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path());
    let signer = DeviceIdentity::generate();
    for table in [
        "devices",
        "device_vouches",
        "device_retirements",
        "worksites",
        "mail_move_deliveries",
        "AGENTS",
        "DEVICES",
    ] {
        assert!(!remote_write_allowed_kind(table, false));
        assert!(!remote_write_allowed_kind(table, true));
        let local = seal(&signer, 1, &row(table, &[("id", "example")], &[]));
        assert!(!store.apply_remote(&local).unwrap());
        assert!(
            !proxy_node_server::sqlite::oplog::contains(store.inner().sqlite_conn(), &local.id)
                .unwrap()
        );
    }
    for (table, definition, seed, key) in [
        (
            "model_catalog",
            "model_version_id TEXT, provider_id TEXT, PRIMARY KEY(model_version_id,provider_id)",
            "'obsolete','provider'",
            &[
                ("model_version_id", "obsolete"),
                ("provider_id", "provider"),
            ][..],
        ),
        (
            "compute_providers",
            "id TEXT PRIMARY KEY",
            "'obsolete'",
            &[("id", "obsolete")][..],
        ),
        (
            "compute_access_modes",
            "id TEXT PRIMARY KEY",
            "'obsolete'",
            &[("id", "obsolete")][..],
        ),
        (
            "harness_transport_config",
            "id TEXT PRIMARY KEY",
            "'obsolete'",
            &[("id", "obsolete")][..],
        ),
    ] {
        assert!(!remote_write_allowed_kind(table, false));
        store
            .inner()
            .sqlite_conn()
            .execute_batch(&format!(
                "CREATE TABLE {table} ({definition}); INSERT INTO {table} VALUES ({seed})"
            ))
            .unwrap();
        let registry_row = row(table, key, &[]);
        let local_upsert = seal(&signer, 1, &registry_row);
        assert!(!store.apply_remote(&local_upsert).unwrap());
        assert!(
            !proxy_node_server::sqlite::oplog::contains(
                store.inner().sqlite_conn(),
                &local_upsert.id
            )
            .unwrap()
        );
        let op = ProxyDbOp {
            mutation: Mutation::Delete,
            ..registry_row
        };
        assert!(store.apply_remote(&seal(&signer, 1, &op)).unwrap());
        assert_eq!(
            store
                .inner()
                .sqlite_conn()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    assert!(!remote_write_allowed_kind("app_config", true));
    let key = &[("key", "entity.avatar.example")];
    let value = format!("proxy://content/{}.png", "b".repeat(64));
    let avatar = row("app_config", key, &[("value", &value)]);
    assert!(store.apply_remote(&seal(&signer, 2, &avatar)).unwrap());
    for invalid in ["proxy://content/photo.png", "proxy://content/../evil"] {
        let image = row("app_config", key, &[("value", invalid)]);
        assert!(!store.apply_remote(&seal(&signer, 3, &image)).unwrap());
    }
    let delete = ProxyDbOp {
        mutation: Mutation::Delete,
        ..avatar
    };
    assert!(!store.apply_remote(&seal(&signer, 4, &delete)).unwrap());
    let retained: String = store
        .inner()
        .sqlite_conn()
        .query_row(
            "SELECT value FROM app_config WHERE key=?1",
            [key[0].1],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, value);
}

#[test]
fn content_storage_accepts_extensions_but_not_paths() {
    let scratch = tempfile::tempdir().unwrap();
    for extension in ["pictures/png", "..", "../evil", "png/../../etc"] {
        assert!(storage::store_bytes(scratch.path(), b"photo", extension).is_err());
    }
    let saved = storage::store_bytes(scratch.path(), b"photo", "png").unwrap();
    assert_eq!(std::fs::read(saved.path).unwrap(), b"photo");
}
