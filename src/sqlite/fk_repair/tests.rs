use super::*;

fn fixture() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         CREATE TABLE parents (id TEXT PRIMARY KEY);
         CREATE TABLE children (
            id TEXT PRIMARY KEY,
            parent_id TEXT NOT NULL REFERENCES parents(id),
            note_id TEXT REFERENCES parents(id)
         );
         CREATE TABLE grandchildren (
            id TEXT PRIMARY KEY,
            child_id TEXT NOT NULL REFERENCES children(id)
         );
         CREATE TABLE keyed (
            child_id TEXT NOT NULL REFERENCES children(id),
            slot INTEGER NOT NULL,
            PRIMARY KEY (child_id, slot)
         ) WITHOUT ROWID;
         INSERT INTO parents VALUES ('p1');
         INSERT INTO children VALUES ('c-ok', 'p1', NULL);
         INSERT INTO children VALUES ('c-note', 'p1', 'p-gone');
         INSERT INTO children VALUES ('c-orphan', 'p-gone', NULL);
         INSERT INTO grandchildren VALUES ('g-ok', 'c-ok');
         INSERT INTO grandchildren VALUES ('g-exposed', 'c-orphan');
         INSERT INTO keyed VALUES ('c-ok', 1);
         INSERT INTO keyed VALUES ('c-gone', 1);",
    )
    .unwrap();
    conn
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

#[test]
fn nulls_nullable_columns_deletes_required_rows_and_follows_the_chain() {
    let conn = fixture();
    let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();

    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
        0
    );
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM children WHERE id = 'c-orphan'"),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM grandchildren WHERE id = 'g-exposed'"
        ),
        0
    );
    let note: Option<String> = conn
        .query_row(
            "SELECT note_id FROM children WHERE id = 'c-note'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(note, None);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM children"), 2);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM grandchildren"), 1);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM keyed"), 1);

    assert_eq!(repaired_row_total(&repairs), 4);
    for expected in [
        OrphanRepair {
            table: "children".into(),
            parent: "parents".into(),
            column: "note_id".into(),
            action: OrphanRepairAction::Nulled,
            count: 1,
        },
        OrphanRepair {
            table: "children".into(),
            parent: "parents".into(),
            column: "parent_id".into(),
            action: OrphanRepairAction::Deleted,
            count: 1,
        },
        OrphanRepair {
            table: "grandchildren".into(),
            parent: "children".into(),
            column: "child_id".into(),
            action: OrphanRepairAction::Deleted,
            count: 1,
        },
        OrphanRepair {
            table: "keyed".into(),
            parent: "children".into(),
            column: "child_id".into(),
            action: OrphanRepairAction::Deleted,
            count: 1,
        },
    ] {
        assert!(repairs.contains(&expected), "{expected:?} in {repairs:?}");
    }
}

#[test]
fn scoped_repair_leaves_other_tables_alone() {
    let conn = fixture();
    let repairs = repair_orphan_foreign_keys(&conn, Some(&["children"]), "test").unwrap();

    assert_eq!(repaired_row_total(&repairs), 2);
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM grandchildren WHERE id = 'g-exposed'"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM pragma_foreign_key_check('grandchildren')"
        ),
        1
    );
}

#[test]
fn a_missing_parent_table_orphans_every_complete_key() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         CREATE TABLE children (
            id TEXT PRIMARY KEY,
            parent_id TEXT REFERENCES parents(id)
         );
         INSERT INTO children VALUES ('c1', 'p1');
         INSERT INTO children VALUES ('c2', NULL);",
    )
    .unwrap();
    let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();
    assert_eq!(repaired_row_total(&repairs), 1);
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM children WHERE parent_id IS NULL"
        ),
        2
    );
}

#[test]
fn composite_keys_with_a_null_column_are_not_violations() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         CREATE TABLE parents (a TEXT, b TEXT, PRIMARY KEY (a, b));
         CREATE TABLE children (
            id TEXT PRIMARY KEY,
            a TEXT,
            b TEXT,
            FOREIGN KEY (a, b) REFERENCES parents(a, b)
         );
         INSERT INTO parents VALUES ('x', 'y');
         INSERT INTO children VALUES ('ok', 'x', 'y');
         INSERT INTO children VALUES ('partial', 'x', NULL);
         INSERT INTO children VALUES ('broken', 'x', 'z');",
    )
    .unwrap();
    let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();
    assert_eq!(repairs.len(), 1);
    assert_eq!(repairs[0].column, "a, b");
    assert_eq!(repairs[0].count, 1);
    let partial: Option<String> = conn
        .query_row("SELECT a FROM children WHERE id = 'partial'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(partial.as_deref(), Some("x"));
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
        0
    );
}
