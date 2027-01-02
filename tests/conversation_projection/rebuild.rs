use super::*;

#[test]
fn sparse_party_rows_survive_reordering_cache_loss_and_compaction() {
    let author = DeviceIdentity::generate();
    let Mutation::Upsert { mut columns } = upsert("direct", "Initial", Value::Null, 0) else {
        unreachable!()
    };
    for name in ["created_at", "updated_at"] {
        columns.push(Column {
            name: name.into(),
            value: Scalar::Text("2026-12-01".into()),
        });
    }
    let initial = seal(&author, 6, Mutation::Upsert { columns });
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
    columns.push(Column {
        name: "updated_at".into(),
        value: Scalar::Text("2026-12-11".into()),
    });
    let direct = seal(&author, 30, Mutation::Upsert { columns });
    let delete = seal(&author, 5, Mutation::Delete);
    for ops in [
        [&initial, &party, &direct],
        [&initial, &direct, &party],
        [&party, &direct, &initial],
        [&direct, &party, &initial],
        [&party, &initial, &direct],
        [&direct, &initial, &party],
    ] {
        for compact in [false, true] {
            let mut peer = Peer::store();
            peer.inner().db.execute_batch("ALTER TABLE conversations ADD COLUMN parent_id TEXT;
                ALTER TABLE conversations ADD COLUMN created_at TEXT NOT NULL;
                ALTER TABLE conversations ADD COLUMN updated_at TEXT NOT NULL;
                INSERT INTO conversations(id, created_at, updated_at) VALUES ('project','2026-12-01','2026-12-01')").unwrap();
            for op in ops {
                assert!(peer.apply_remote(op).unwrap());
            }
            peer.stage_projection_repair_batch(16, Duration::from_secs(2))
                .unwrap();
            let db = &peer.inner().db;
            db.execute("DELETE FROM oplog_db.conversation_images", [])
                .unwrap();
            if compact {
                // The newest relay arrival is never compacted.
                let tail_below = !std::ptr::eq(ops[2], &direct);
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
                    2 - usize::from(tail_below)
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
                    "SELECT parent_id, created_at, updated_at FROM conversations WHERE id='child'",
                    [],
                    |row| Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?
                    ))
                )
                .unwrap(),
                (None, "2026-12-01".into(), "2026-12-11".into())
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
            let private = seal(
                &author,
                40,
                upsert("private_thread", "Private", Value::Null, 0),
            );
            assert!(peer.apply_remote(&private).unwrap());
            assert_eq!(peer.inner().image().0, "private_thread");
            let cut = seal(&author, 8, Mutation::Delete);
            assert!(peer.apply_remote(&cut).unwrap());
            assert_eq!(
                peer.inner()
                    .db
                    .query_row(
                        "SELECT count(*) FROM conversations WHERE id='child'",
                        [],
                        |row| row.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
        }
    }
}
