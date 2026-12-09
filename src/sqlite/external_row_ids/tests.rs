use super::migrate::{insert_aliases, merge_duplicate_endpoints, rekey_rows, validate_mapping};
use super::*;

fn alias_connection() -> Connection {
    let conn = Connection::open_in_memory().expect("open alias database");
    conn.execute_batch(
        "CREATE TABLE external_row_id_aliases (
                table_name TEXT NOT NULL,
                legacy_id TEXT NOT NULL,
                canonical_id TEXT NOT NULL,
                learned_at TEXT NOT NULL,
                PRIMARY KEY (table_name, legacy_id),
                CHECK (legacy_id != canonical_id)
             );
             ATTACH DATABASE ':memory:' AS oplog_db;",
    )
    .expect("create alias table");
    crate::sqlite::oplog_db::ensure_oplog_db_schema(&conn).expect("create alias oplog schema");
    conn
}

fn endpoints_connection() -> Connection {
    let conn = alias_connection();
    conn.execute_batch(
        "CREATE TABLE thread_source_endpoints (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                device_id TEXT NOT NULL,
                home_path TEXT NOT NULL,
                profile_name TEXT NOT NULL DEFAULT '',
                display_name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
             );",
    )
    .expect("create endpoints table");
    conn
}

fn insert_endpoint(conn: &Connection, id: &str, home_path: &str) {
    conn.execute(
        "INSERT INTO thread_source_endpoints (id, provider, device_id, home_path)
             VALUES (?1, 'codex', 'device', ?2)",
        params![id, home_path],
    )
    .expect("insert endpoint");
}

fn endpoint_ids(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT id FROM thread_source_endpoints ORDER BY id")
        .expect("prepare ids");
    stmt.query_map([], |row| row.get::<_, String>(0))
        .expect("query ids")
        .collect::<Result<Vec<_>, _>>()
        .expect("read ids")
}

#[test]
fn duplicate_endpoint_rows_merge_into_their_canonical_twin_instead_of_failing() {
    let conn = endpoints_connection();
    let shared = canonical_endpoint_id("codex", "device", "/Users/alex/shared", "");
    let twins = canonical_endpoint_id("codex", "device", "/Users/alex/twins", "");
    let alone = canonical_endpoint_id("codex", "device", "/Users/alex/alone", "");
    insert_endpoint(&conn, &shared, "/Users/alex/shared");
    insert_endpoint(&conn, "legacy-shared", "/Users/alex/shared");
    insert_endpoint(&conn, "legacy-twin-old", "/Users/alex/twins");
    insert_endpoint(&conn, "legacy-twin-new", "/Users/alex/twins");
    insert_endpoint(&conn, "legacy-alone", "/Users/alex/alone");
    insert_alias(&conn, &alone, "somewhere-else");

    let mapping = HashMap::from([
        ("legacy-shared".to_string(), shared.clone()),
        ("legacy-twin-old".to_string(), twins.clone()),
        ("legacy-twin-new".to_string(), twins.clone()),
        ("legacy-alone".to_string(), alone.clone()),
    ]);
    let (survivors, merged) = merge_duplicate_endpoints(&conn, mapping).expect("merge twins");
    assert_eq!(
        merged,
        HashMap::from([
            ("legacy-shared".to_string(), shared.clone()),
            ("legacy-twin-old".to_string(), twins.clone()),
        ])
    );
    assert_eq!(
        survivors,
        HashMap::from([
            ("legacy-twin-new".to_string(), twins.clone()),
            ("legacy-alone".to_string(), alone.clone()),
        ])
    );
    validate_mapping(&conn, ENDPOINTS, &survivors).expect("survivors validate");
    insert_aliases(&conn, ENDPOINTS, &survivors).expect("survivor aliases");
    insert_aliases(&conn, ENDPOINTS, &merged).expect("merged aliases");
    rekey_rows(&conn, ENDPOINTS, &survivors).expect("rekey survivors");

    let mut expected = vec![shared.clone(), twins.clone(), alone.clone()];
    expected.sort();
    assert_eq!(endpoint_ids(&conn), expected);
    assert_eq!(
        resolve_alias(&conn, ENDPOINTS, "legacy-shared").expect("resolve"),
        Some(shared)
    );
    assert_eq!(
        resolve_alias(&conn, ENDPOINTS, "legacy-twin-old").expect("resolve"),
        Some(twins.clone())
    );
    let (again, merged_again) =
        merge_duplicate_endpoints(&conn, HashMap::new()).expect("second merge");
    assert!(again.is_empty() && merged_again.is_empty());
}

fn insert_alias(conn: &Connection, legacy_id: &str, canonical_id: &str) {
    conn.execute(
        "INSERT INTO external_row_id_aliases (
                table_name, legacy_id, canonical_id, learned_at
             ) VALUES ('thread_source_endpoints', ?1, ?2, datetime('now'))",
        params![legacy_id, canonical_id],
    )
    .expect("insert alias");
}

#[test]
fn resolve_alias_rejects_cycle_without_mutating_it() {
    let conn = alias_connection();
    insert_alias(&conn, "cycle-a", "cycle-b");
    insert_alias(&conn, "cycle-b", "cycle-a");

    let error = resolve_alias(&conn, ENDPOINTS, "cycle-a").unwrap_err();
    assert!(error.to_string().contains("alias cycle"));
    assert_eq!(
        conn.query_row(
            "SELECT canonical_id FROM external_row_id_aliases
                 WHERE table_name = ?1 AND legacy_id = 'cycle-a'",
            params![ENDPOINTS],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "cycle-b"
    );
}

#[test]
fn remember_alias_normalizes_target_and_rejects_inverse_cycle() {
    let conn = alias_connection();
    insert_alias(&conn, "legacy-b", "canonical-c");

    remember_alias(&conn, ENDPOINTS, "legacy-a", "legacy-b").unwrap();
    assert_eq!(
        resolve_alias(&conn, ENDPOINTS, "legacy-a").unwrap(),
        Some("canonical-c".to_string())
    );

    let error = remember_alias(&conn, ENDPOINTS, "canonical-c", "legacy-a").unwrap_err();
    assert!(error.to_string().contains("alias cycle"));
    assert_eq!(
        resolve_alias(&conn, ENDPOINTS, "canonical-c").unwrap(),
        None
    );
}
