#![allow(unused_imports)]
use super::*;

use super::*;

#[test]
fn ensure_repairs_missing_pending_dependency_schema_without_losing_queue() {
    let conn = Connection::open_in_memory().expect("open database");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS oplog_db;")
        .expect("attach oplog database");
    ensure_oplog_db_schema(&conn).expect("create schema");
    conn.execute_batch(
        "INSERT INTO oplog_db.oplog (
                 op_id, hlc, device_id, store_id, payload, envelope,
                 table_name, row_pk, origin, applied
             ) VALUES (
                 zeroblob(32), 1, zeroblob(32), 'external-row', X'', X'',
                 'entries', 'row-1', 0, 1
             );
             INSERT INTO oplog_db.external_row_pending_ops (op_id, queued_at)
             VALUES (zeroblob(32), '2026-08-26T00:00:00Z');
             DROP INDEX oplog_db.idx_external_row_pending_dependency;
             DROP TABLE oplog_db.external_row_pending_dependencies;",
    )
    .expect("simulate a database created before dependency indexing");

    ensure_oplog_db_schema(&conn).expect("repair missing dependency schema");
    ensure_oplog_db_schema(&conn).expect("repair is idempotent");

    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM oplog_db.external_row_pending_ops",
            [],
            |row| row.get(0),
        )
        .expect("count preserved queue");
    assert_eq!(pending, 1, "schema repair must preserve pending work");
    conn.execute(
        "INSERT INTO oplog_db.external_row_pending_dependencies (
                 op_id, table_name, row_id
             ) VALUES (zeroblob(32), 'entries', 'row-1')",
        [],
    )
    .expect("the repaired dependency table accepts indexed work");
    assert!(
        oplog_index_exists(&conn, "idx_external_row_pending_dependency")
            .expect("probe repaired index")
    );
}

#[test]
fn ensure_rejects_a_same_named_pending_dependency_index_with_the_wrong_shape() {
    let conn = Connection::open_in_memory().expect("open database");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS oplog_db;")
        .expect("attach oplog database");
    ensure_oplog_db_schema(&conn).expect("create schema");
    conn.execute_batch(
        "DROP INDEX oplog_db.idx_external_row_pending_dependency;
             CREATE INDEX oplog_db.idx_external_row_pending_dependency
                 ON external_row_pending_dependencies(op_id, table_name, row_id);",
    )
    .expect("replace index with the wrong column order");

    let error = ensure_oplog_db_schema(&conn).expect_err("wrong index shape must fail closed");
    assert!(
        error.to_string().contains("mesh runtime schema incomplete"),
        "unexpected error: {error}"
    );
}

#[test]
fn ensure_rejects_a_pending_dependency_index_with_non_binary_collation() {
    let conn = Connection::open_in_memory().expect("open database");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS oplog_db;")
        .expect("attach oplog database");
    ensure_oplog_db_schema(&conn).expect("create schema");
    conn.execute_batch(
        "DROP INDEX oplog_db.idx_external_row_pending_dependency;
             CREATE INDEX oplog_db.idx_external_row_pending_dependency
                 ON external_row_pending_dependencies(
                     table_name COLLATE NOCASE, row_id, op_id
                 );",
    )
    .expect("replace index with a non-binary key collation");

    let error = ensure_oplog_db_schema(&conn).expect_err("wrong collation must fail closed");
    assert!(
        error.to_string().contains("mesh runtime schema incomplete"),
        "unexpected error: {error}"
    );
}

#[test]
fn ensure_rejects_a_pending_dependency_index_owned_by_another_table() {
    let conn = Connection::open_in_memory().expect("open database");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS oplog_db;")
        .expect("attach oplog database");
    ensure_oplog_db_schema(&conn).expect("create schema");
    conn.execute_batch(
        "DROP INDEX oplog_db.idx_external_row_pending_dependency;
             CREATE TABLE oplog_db.dependency_index_decoy (
                 table_name TEXT NOT NULL,
                 row_id TEXT NOT NULL,
                 op_id BLOB NOT NULL
             );
             CREATE INDEX oplog_db.idx_external_row_pending_dependency
                 ON dependency_index_decoy(table_name, row_id, op_id);",
    )
    .expect("move the same-named index to another table");

    let error = ensure_oplog_db_schema(&conn).expect_err("wrong index owner must fail closed");
    assert!(
        error.to_string().contains("mesh runtime schema incomplete"),
        "unexpected error: {error}"
    );
}

#[test]
fn ensure_rejects_pending_dependencies_without_cascade_semantics() {
    let conn = Connection::open_in_memory().expect("open database");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS oplog_db;")
        .expect("attach oplog database");
    ensure_oplog_db_schema(&conn).expect("create schema");
    conn.execute_batch(
        "DROP INDEX oplog_db.idx_external_row_pending_dependency;
             DROP TABLE oplog_db.external_row_pending_dependencies;
             CREATE TABLE oplog_db.external_row_pending_dependencies (
                 op_id BLOB NOT NULL REFERENCES external_row_pending_ops(op_id),
                 table_name TEXT NOT NULL,
                 row_id TEXT NOT NULL,
                 PRIMARY KEY (op_id, table_name, row_id)
             );
             CREATE INDEX oplog_db.idx_external_row_pending_dependency
                 ON external_row_pending_dependencies(table_name, row_id, op_id);",
    )
    .expect("replace the dependency table without delete cascade");

    let error = ensure_oplog_db_schema(&conn).expect_err("missing cascade must fail closed");
    assert!(
        error.to_string().contains("mesh runtime schema incomplete"),
        "unexpected error: {error}"
    );
}
