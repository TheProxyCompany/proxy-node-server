#![allow(unused_imports)]
use super::*;

/// One env-configured (`PROXY_MESH_PEERS`) peer's lifetime: trust its
/// `/identity` directly, record the link, then run its pull loop.
pub(crate) async fn peer_pull_loop<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: Arc<P>,
    graph: G,
    mesh: Arc<MeshContext>,
    base_url: String,
) {
    let source = HttpPullSource::new(base_url.clone());

    let peer = loop {
        match register_peer(&*pool, &source, mesh.identity.identity()).await {
            Ok(peer) => break peer,
            Err(error) => {
                tracing::warn!(%base_url, %error, "mesh pull: peer registration failed; retrying");
                tokio::time::sleep(REGISTER_RETRY_BACKOFF).await;
            }
        }
    };
    let link_reserved = mesh.links.lock().is_ok_and(|mut links| {
        if links.contains_key(&peer) {
            return false;
        }
        links.insert(
            peer,
            MeshLinkStatus {
                base_url: base_url.clone(),
                registered: true,
                last_pull_at: None,
                applied_total: 0,
                behind: 0,
            },
        );
        true
    });
    if !link_reserved {
        tracing::info!(peer = %peer.to_hex(), %base_url, "mesh pull: peer already has a live link; duplicate loop stopped");
        return;
    }
    tracing::info!(peer = %peer.to_hex(), %base_url, "mesh pull: peer trusted; pull loop live");
    mesh.kick_pages(PagesKick::NewLink);
    graph.kick_party_wake(pool.data_dir(), &pool, &mesh);
    peer_link_loop(pool, graph, mesh, source, base_url, peer).await
}

/// A trusted peer's pull lifetime: resume from its persisted cursor, then
/// watch-then-pull forever.
pub(crate) async fn peer_link_loop<
    P: crate::mesh_sync::host::MeshPoolHost<Db: crate::mesh_sync::store::RowSyncHost>,
    G: MeshGraphApplier<P>,
>(
    pool: Arc<P>,
    graph: G,
    mesh: Arc<MeshContext>,
    source: HttpPullSource,
    base_url: String,
    peer: DeviceId,
) {
    let (cursor, relay_cursor, relay_sec1) = loop {
        let state = pool.get().and_then(|db| {
            let cursor = oplog::load_cursor(db.sqlite_conn(), &peer)?;
            let relay_cursor = oplog::load_relay_cursor(db.sqlite_conn(), &peer)?;
            let key = db.verifying_key_for(&peer.to_hex())?.ok_or_else(|| {
                SqliteError::Other("trusted peer has no stored verifying key".into())
            })?;
            let sec1 = <[u8; 33]>::try_from(key.as_slice()).map_err(|_| {
                SqliteError::Other("trusted peer key is not a compressed SEC1 point".into())
            })?;
            let derived = DeviceIdentity::device_id_from_sec1(&sec1).map_err(|error| {
                SqliteError::Other(format!("trusted peer key is invalid: {error}"))
            })?;
            if derived != peer {
                return Err(SqliteError::Other(
                    "trusted peer key does not derive its device id".into(),
                ));
            }
            Ok((cursor, relay_cursor, sec1))
        });
        match state {
            Ok(state) => break state,
            Err(error) => {
                tracing::warn!(peer = %peer.to_hex(), %error, "mesh pull: durable cursor/key load failed; retrying");
                tokio::time::sleep(REGISTER_RETRY_BACKOFF).await;
            }
        }
    };

    let mut link = PeerLink::new_authenticated(
        source,
        Some(base_url),
        peer,
        cursor,
        relay_sec1,
        relay_cursor,
    );
    let mut last_attestation_refresh = None;
    let mut quarantine_replay = QuarantineReplayCadence::default();
    let mut recovery_refresh_attempted = false;
    loop {
        let current_vouch = mesh
            .vouched_keys
            .lock()
            .ok()
            .and_then(|keys| keys.get(&peer).copied());
        let Some(vouched_sec1) = current_vouch else {
            tracing::info!(
                peer = %peer.to_hex(),
                "mesh pull: peer vouch was removed; terminating authenticated link"
            );
            return;
        };
        if vouched_sec1 != relay_sec1 {
            tracing::warn!(
                peer = %peer.to_hex(),
                "mesh pull: peer vouch key changed; terminating link before replay"
            );
            return;
        }
        let mut attestation_refreshed = false;
        let refresh_due = last_attestation_refresh
            .is_none_or(|last: Instant| last.elapsed() >= DISCOVERY_RESCAN_INTERVAL);
        if refresh_due {
            match device_book::learn_attested_devices(
                &pool,
                &link.source,
                &peer,
                &vouched_sec1,
                &mesh,
            )
            .await
            {
                Ok(_) => attestation_refreshed = true,
                Err(error) => {
                    tracing::debug!(peer = %peer.to_hex(), %error, "mesh pull: attested device history refresh failed")
                }
            }
            last_attestation_refresh = Some(Instant::now());
        }

        let registry = match device_book::load_registry_for_peer(&pool, &peer) {
            Ok(registry) => registry,
            Err(error) => {
                tracing::warn!(peer = %peer.to_hex(), %error, "mesh pull: registry load failed");
                tokio::time::sleep(PULL_FALLBACK_INTERVAL).await;
                continue;
            }
        };

        let replay_due = quarantine_replay.due(attestation_refreshed, DISCOVERY_RESCAN_INTERVAL);
        let replayed = if !replay_due {
            0
        } else {
            let replay = match pool.get().and_then(|db| db.mesh_scope_for(&peer.to_hex())) {
                Ok(scope) => {
                    replay_quarantined_ops_for_peer(
                        &pool,
                        &graph,
                        &mesh,
                        &registry,
                        &scope,
                        &peer,
                        Some(relay_sec1),
                        false,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match replay {
                Ok(report) => {
                    if report.applied > 0 || report.retained_out_of_scope > 0 {
                        tracing::info!(
                            peer = %peer.to_hex(),
                            scanned = report.scanned,
                            applied = report.applied,
                            already_applied = report.already_applied,
                            retained_out_of_scope = report.retained_out_of_scope,
                            waiting_for_attestation = report.waiting_for_attestation,
                            retained_with_error = report.retained_with_error,
                            "mesh pull: resolved quarantined operations"
                        );
                    } else if report.scanned > 0 {
                        tracing::debug!(
                            peer = %peer.to_hex(),
                            scanned = report.scanned,
                            retained_out_of_scope = report.retained_out_of_scope,
                            waiting_for_attestation = report.waiting_for_attestation,
                            retained_with_error = report.retained_with_error,
                            "mesh pull: quarantined operations not ready"
                        );
                    }
                    quarantine_replay.record_attempt(report.applied);
                    report.applied
                }
                Err(error) => {
                    tracing::debug!(peer = %peer.to_hex(), %error, "mesh pull: quarantined replay deferred");
                    quarantine_replay.record_attempt(0);
                    0
                }
            }
        };

        let was_skipping_unattested = link.skip_unattested_once;
        let drained = link
            .drain(&pool, &graph, &mesh, &registry, Some(relay_sec1))
            .await;
        match drained {
            Ok(drained) => {
                let applied = drained + replayed;
                recovery_refresh_attempted = false;
                if let Ok(mut links) = mesh.links.lock()
                    && let Some(status) = links.get_mut(&peer)
                {
                    status.last_pull_at = Some(unix_ms());
                    status.applied_total += applied as u64;
                }
                {
                    let pool = Arc::clone(&pool);
                    tokio::task::spawn_blocking(move || {
                        let stamped = pool
                            .with_oplog_transaction("mesh pull drain stamp", |conn| {
                                crate::mesh_sync::note_peer_drained(conn, &peer)
                            });
                        if let Err(error) = stamped {
                            tracing::debug!(%error, "mesh pull: drain stamp write failed");
                        }
                    });
                }
                if applied > 0 {
                    mesh.kick_pages(PagesKick::Drain);
                    let materialize_pool = Arc::clone(&pool);
                    let materialize_graph = graph.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        let db = materialize_pool.get()?;
                        let data_root = db.data_dir().to_path_buf();
                        let policy = party_files::PartyAuthorPolicy::from_env();
                        let report = party_files::materialize(&db, &data_root, &policy);
                        materialize_graph.after_party_files_materialize(&db, &data_root);
                        Ok::<Vec<String>, SqliteError>(report)
                    })
                    .await;
                    match outcome {
                        Ok(Ok(report)) => {
                            for line in report {
                                tracing::info!(target: "standing_parties", "{line}");
                            }
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "post-drain party materialize failed");
                        }
                        Err(error) => {
                            tracing::warn!(%error, "post-drain party materialize panicked");
                        }
                    }
                    mesh.kick_content_blobs();
                }
            }
            Err(error) => {
                let error_text = error.to_string();
                let is_transport_err = error_text.contains("http request failed");
                let is_unattested_signer = error_text.contains("blocked by unknown signing device");
                if (!recovery_refresh_attempted && !is_transport_err)
                    || (is_unattested_signer && !was_skipping_unattested)
                {
                    recovery_refresh_attempted = true;
                    match device_book::learn_attested_devices(
                        &pool,
                        &link.source,
                        &peer,
                        &vouched_sec1,
                        &mesh,
                    )
                    .await
                    {
                        Ok(_) => {
                            last_attestation_refresh = Some(Instant::now());
                            link.skip_unattested_once = true;
                            continue;
                        }
                        Err(refresh_error) => {
                            tracing::debug!(
                                peer = %peer.to_hex(),
                                %refresh_error,
                                "mesh pull: attested history recovery failed"
                            );
                            if is_unattested_signer && !was_skipping_unattested {
                                link.skip_unattested_once = true;
                                continue;
                            }
                        }
                    }
                }
                if is_transport_err {
                    tracing::debug!(peer = %peer.to_hex(), %error, "mesh pull: drain failed; backing off");
                } else {
                    tracing::warn!(peer = %peer.to_hex(), %error, "mesh pull: drain failed; backing off");
                }
                tokio::time::sleep(PULL_FALLBACK_INTERVAL).await;
                continue;
            }
        }

        let base_url = mesh
            .links
            .lock()
            .ok()
            .and_then(|links| links.get(&peer).map(|status| status.base_url.clone()));
        if let Some(base_url) = base_url {
            device_book::refresh_peer_sessions(&link.http_client, &mesh, &peer, &base_url).await;
        }

        if quarantine_replay.follow_up_due {
            tokio::task::yield_now().await;
            continue;
        }

        link.wait_for_next_trigger(mesh.identity.identity(), PULL_FALLBACK_INTERVAL)
            .await;
    }
}
