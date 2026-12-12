use super::*;

#[test]
fn sparse_party_rows_survive_reordering_cache_loss_and_compaction() {
    let author = DeviceIdentity::generate();
    let party = seal(
        &author,
        10,
        upsert(
            "party",
            "Original",
            json!({"party_dispatch":{"revision":1}}),
            0,
        ),
    );
    let Mutation::Upsert { mut columns } = upsert("direct", "Stub", Value::Null, 0) else {
        unreachable!()
    };
    columns.push(Column {
        name: "parent_id".into(),
        value: Scalar::Text("project".into()),
    });
    let direct = seal(&author, 30, Mutation::Upsert { columns });
    let delete = seal(&author, 5, Mutation::Delete);
    for ops in [[&party, &direct], [&direct, &party]] {
        for compact in [false, true] {
            let mut peer = Peer::store();
            peer.inner().db.execute_batch("ALTER TABLE conversations ADD COLUMN parent_id TEXT; INSERT INTO conversations(id) VALUES ('project')").unwrap();
            for op in ops {
                assert!(peer.apply_remote(op).unwrap());
            }
            peer.stage_projection_repair_batch(16, Duration::from_secs(2))
                .unwrap();
            let db = &peer.inner().db;
            db.execute("DELETE FROM oplog_db.conversation_images", [])
                .unwrap();
            if compact {
                assert_eq!(
                    proxy_node_server::sqlite::retention::delete_row_below(
                        db,
                        "proxydb",
                        "conversations",
                        "child",
                        direct.order_key(),
                        None
                    )
                    .unwrap(),
                    1
                );
                db.execute("DELETE FROM oplog_db.conversation_images", [])
                    .unwrap();
            }
            assert!(peer.apply_remote(&delete).unwrap());
            assert_eq!(
                peer.inner().image(),
                (
                    "party".into(),
                    "Original".into(),
                    Some(json!({"party_dispatch":{"revision":1}}).to_string()),
                    0
                )
            );
            let db = &peer.inner().db;
            assert_eq!(
                db.query_row(
                    "SELECT parent_id FROM conversations WHERE id='child'",
                    [],
                    |row| row.get::<_, Option<String>>(0)
                )
                .unwrap(),
                None
            );
            let live = proxy_node_server::mesh_sync::emit::read_row_image(
                db,
                "conversations",
                "id",
                "child",
            )
            .unwrap()
            .unwrap();
            assert!(
                proxy_node_server::mesh_sync::upsert_covered_by_newest(
                    db,
                    "conversations",
                    &[("id", "child")],
                    &live
                )
                .unwrap()
            );
            for op in [&direct, &delete] {
                assert_eq!(
                    proxy_node_server::sqlite::oplog::load_op(db, &op.id)
                        .unwrap()
                        .unwrap()
                        .to_bytes()
                        .unwrap(),
                    op.to_bytes().unwrap()
                );
            }
        }
    }
}
