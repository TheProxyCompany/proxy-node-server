use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxy_node_server::{
    DeviceIdentity, DeviceRegistry, HeadPublisher, HttpPullSource, KvStore, NodeClock, OpLog,
    OplogWriter, OrderKey, ServeState, WATCH_DEFAULT_WAIT, WATCH_EMPTY_BACKOFF,
    learn_attested_devices, learn_devices, load_cursor, load_peer_keys, load_relay_caller_keys,
    load_relay_cursor, register_peer_with_key, relay_router, replay, replay_oplog_file, router,
    save_cursor, save_peer_keys, save_relay_caller_keys, save_relay_cursor, sync_once,
    sync_relay_once,
};

use super::identity::read_scalar;
use super::watch::{
    Link, WATCH_REPROBE_INTERVAL, jitter, wait_for_any_legacy_watch, wait_for_any_relay_watch,
};
use super::{KEY_FILE, OPLOG_FILE};

pub fn run(
    data_dir: PathBuf,
    listen: SocketAddr,
    peers: Vec<String>,
    legacy_v1: bool,
    pull_interval: u64,
) -> Result<(), String> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(serve(data_dir, listen, peers, legacy_v1, pull_interval))
}

async fn serve(
    data_dir: PathBuf,
    listen: SocketAddr,
    peers: Vec<String>,
    legacy_v1: bool,
    pull_interval: u64,
) -> Result<(), String> {
    let scalar = read_scalar(&data_dir.join(KEY_FILE))?;
    let identity =
        Arc::new(DeviceIdentity::import_raw(&scalar).map_err(|e| format!("load key: {e}"))?);
    let clock = NodeClock::new(&identity.device_id());

    let mut registry = DeviceRegistry::new();
    registry.insert_key(*identity.verifying_key());
    // Peer keys must be in the registry BEFORE the replay below, or ops
    // previously pulled (and fsynced) from peers read as unknown-device
    // frames and vanish from memory while the cursors still say they were
    // pulled.
    let known = load_peer_keys(&data_dir, &mut registry);
    if known > 0 {
        println!("loaded {known} known peer key(s)");
    }
    // Shared so the /devices route gossips these keys while the pull loop
    // both learns new ones and verifies pulled ops against them.
    let registry = Arc::new(Mutex::new(registry));

    let mut relay_callers = DeviceRegistry::new();
    relay_callers.insert_key(*identity.verifying_key());
    let known_relay_callers = load_relay_caller_keys(&data_dir, &mut relay_callers);
    if known_relay_callers > 0 {
        println!("loaded {known_relay_callers} direct relay caller key(s)");
    }
    let relay_callers = Arc::new(Mutex::new(relay_callers));

    let oplog_path = data_dir.join(OPLOG_FILE);
    let log = Arc::new(Mutex::new(OpLog::new()));
    let store = Mutex::new(KvStore::new());
    {
        let mut log = log.lock().expect("oplog mutex poisoned");
        replay_oplog_file(
            &oplog_path,
            &registry.lock().expect("registry mutex poisoned"),
            &mut log,
        )
        .map_err(|e| format!("replay oplog: {e}"))?;
        let mut store = store.lock().expect("store mutex poisoned");
        replay(&log, &mut *store).map_err(|e| format!("replay store: {e}"))?;
    }
    let writer =
        Mutex::new(OplogWriter::open(&oplog_path).map_err(|e| format!("open oplog: {e}"))?);

    // Push publisher for this node's own `/watch`: peers watching us are woken
    // the instant we append (relay) an op, instead of polling. Seeded with the
    // post-replay head; correctness always reads the authoritative log head.
    let head_pub = HeadPublisher::new(
        log.lock()
            .expect("oplog mutex poisoned")
            .head()
            .unwrap_or(OrderKey::MIN),
    );

    let state = ServeState::new(identity.clone(), log.clone(), registry.clone())
        .with_relay_callers(relay_callers.clone())
        .with_watch(head_pub.watch());
    let app = if legacy_v1 {
        router(state)
    } else {
        relay_router(state)
    };
    #[cfg(feature = "node-host")]
    let app = {
        let _ = proxy_node_server::data_root::ensure_directory_structure(&data_dir);
        let agent_host = proxy_node_server::agent_host::AgentHost::open(data_dir.join("agents"))
            .map_err(|e| format!("open agent host: {e}"))?;
        let is_loopback = listen.ip().is_loopback();
        let bearer = std::env::var("PNS_AGENT_TOKEN").ok();
        let authority = std::sync::Arc::new(
            move |headers: &axum::http::HeaderMap,
                  _agent_id: &str,
                  _op: proxy_node_server::agent_host::http::HostOperation| {
                if let Some(expected) = bearer.as_deref() {
                    let ok = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .is_some_and(|tok| tok == expected);
                    if ok {
                        return Ok(());
                    }
                } else if is_loopback {
                    return Ok(());
                }
                Err(proxy_node_server::agent_host::HostError::Forbidden)
            },
        );
        app.nest(
            "/agents",
            proxy_node_server::agent_host::http::router(agent_host, authority),
        )
    };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    println!("pnsd serving {} on {listen}", identity.device_id());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("server exited: {e}");
        }
    });

    let mut links: Vec<Link> = Vec::new();
    let mut learned_keys = false;
    for base in peers {
        let source = HttpPullSource::new(&base);
        match register_peer_with_key(&source, &registry).await {
            Ok((peer_id, peer_key, newly_added)) => {
                // A NEWLY learned key that fails to persist must not
                // verify ops at all -- not for this peer's target, and not
                // transitively via other peers' logs -- or a cursor could
                // advance past ops the next startup replay skips as
                // unknown-device. Evict exactly what this registration
                // introduced and skip the peer. A key that was already
                // durable (peers.bin, or the local identity) stays: the
                // failed save is atomic and left the old file intact, so
                // pulling with it is safe.
                if newly_added {
                    if let Err(e) =
                        save_peer_keys(&data_dir, &registry.lock().expect("registry poisoned"))
                    {
                        registry.lock().expect("registry poisoned").remove(&peer_id);
                        eprintln!("persist peer keys: {e}; skipping peer {base} this run");
                        continue;
                    }
                    learned_keys = true;
                }
                let newly_added_relay_caller = {
                    let mut callers = relay_callers.lock().expect("relay callers poisoned");
                    let newly_added = !callers.contains(&peer_id);
                    callers
                        .insert_sec1(&peer_key)
                        .map_err(|e| format!("register relay caller {peer_id}: {e}"))?;
                    newly_added
                };
                if newly_added_relay_caller
                    && let Err(e) = save_relay_caller_keys(
                        &data_dir,
                        &relay_callers.lock().expect("relay callers poisoned"),
                    )
                {
                    relay_callers
                        .lock()
                        .expect("relay callers poisoned")
                        .remove(&peer_id);
                    eprintln!("persist direct relay caller: {e}; skipping peer {base} this run");
                    continue;
                }
                // Gossip: adopt every device this peer vouches for so ops it
                // relays from third parties verify. Same durability rule --
                // persist before pulling, roll back exactly what we added on
                // a failed save so no un-persisted key ever verifies an op.
                let learned = if legacy_v1 {
                    learn_devices(&source, &registry).await
                } else {
                    learn_attested_devices(&source, peer_id, &peer_key, &registry).await
                };
                match learned {
                    Ok(added) if !added.is_empty() => {
                        if let Err(e) =
                            save_peer_keys(&data_dir, &registry.lock().expect("registry poisoned"))
                        {
                            let mut reg = registry.lock().expect("registry poisoned");
                            for id in &added {
                                reg.remove(id);
                            }
                            eprintln!("persist gossiped keys from {base}: {e}");
                        } else {
                            learned_keys = true;
                            println!("learned {} device key(s) via {peer_id}", added.len());
                        }
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("learn devices {base}: {e}"),
                }
                let relay_cursor = load_relay_cursor(&data_dir, &peer_id);
                let legacy_cursor = load_cursor(&data_dir, &peer_id);
                let protocol = if legacy_v1 { "legacy v1" } else { "relay v2" };
                println!("peer {peer_id} at {base} ({protocol})");
                links.push(Link {
                    source,
                    peer_id,
                    peer_key,
                    relay_cursor,
                    legacy_cursor,
                    poll_only_until: None,
                });
            }
            Err(e) => eprintln!("register peer {base}: {e}"),
        }
    }

    // The startup replay ran before these keys existed (first run, or a
    // lost/corrupt peers.bin): frames it skipped as unknown-device are
    // recoverable NOW that the registry is complete, not at next restart.
    // OpLog::append dedups, so re-replaying is idempotent.
    if learned_keys {
        let mut log = log.lock().expect("oplog mutex poisoned");
        let recovered = replay_oplog_file(
            &oplog_path,
            &registry.lock().expect("registry mutex poisoned"),
            &mut log,
        )
        .map_err(|e| format!("re-replay oplog: {e}"))?;
        if recovered > 0 {
            println!("recovered {recovered} op(s) for newly known peers");
            let mut store = store.lock().expect("store mutex poisoned");
            replay(&log, &mut *store).map_err(|e| format!("replay store: {e}"))?;
            if let Some(head) = log.head() {
                head_pub.publish(head);
            }
        }
    }

    // `--pull-interval` is the per-link fallback/jitter cadence. A relay
    // watch failure switches only that link to relay polling; it never
    // selects the legacy protocol.
    let interval = Duration::from_secs(pull_interval);
    loop {
        // 1. Drain every peer to exhaustion, so a short-limit page never waits
        //    on the watch/timer -- pagination spins pages with no sleep. Both
        //    push-capable and poll-only peers are pulled here each round.
        for link in &mut links {
            loop {
                if legacy_v1 {
                    let before = link.legacy_cursor;
                    let result = sync_once(
                        &link.source,
                        &registry,
                        &clock,
                        &log,
                        &store,
                        &mut link.legacy_cursor,
                        Some(&writer),
                    )
                    .await;
                    if link.legacy_cursor != before
                        && let Err(e) = save_cursor(&data_dir, &link.peer_id, link.legacy_cursor)
                    {
                        eprintln!("save cursor {}: {e}", link.peer_id);
                    }
                    let applied = match &result {
                        Ok(n) if *n > 0 => {
                            println!("pulled {n} op(s) from {}", link.peer_id);
                            if let Some(head) = log.lock().expect("oplog mutex poisoned").head() {
                                head_pub.publish(head);
                            }
                            *n
                        }
                        Ok(_) => 0,
                        Err(e) => {
                            eprintln!("pull {}: {e}", link.peer_id);
                            0
                        }
                    };
                    if applied == 0 || link.legacy_cursor == before {
                        break;
                    }
                } else {
                    let before = link.relay_cursor;
                    let result = sync_relay_once(
                        &link.source,
                        &identity,
                        link.peer_id,
                        &link.peer_key,
                        &registry,
                        &clock,
                        &log,
                        &store,
                        &mut link.relay_cursor,
                        Some(&writer),
                    )
                    .await;
                    if link.relay_cursor != before
                        && let Err(e) =
                            save_relay_cursor(&data_dir, &link.peer_id, link.relay_cursor)
                    {
                        eprintln!("save relay cursor {}: {e}", link.peer_id);
                    }
                    let keep_draining = match &result {
                        Ok(outcome) => {
                            if outcome.received > 0 {
                                println!(
                                    "pulled {} relay op(s) from {}",
                                    outcome.received, link.peer_id
                                );
                            }
                            if outcome.appended > 0
                                && let Some(head) = log.lock().expect("oplog mutex poisoned").head()
                            {
                                head_pub.publish(head);
                            }
                            outcome.received > 0 || outcome.reset
                        }
                        Err(e) => {
                            eprintln!("relay pull {}: {e}", link.peer_id);
                            false
                        }
                    };
                    if !keep_draining || link.relay_cursor == before {
                        break;
                    }
                }
            }
        }

        // 2. Re-probe: a poll-only peer whose backoff elapsed rejoins the
        //    watch race, so an upgraded/restarted peer regains push delivery.
        let now = Instant::now();
        for link in &mut links {
            if link.poll_only_until.is_some_and(|deadline| now >= deadline) {
                link.poll_only_until = None;
            }
        }

        // 3. Wait for the next pull trigger, per-link:
        //    - push-capable peers: block on their `/watch` race;
        //    - poll-only peers: bounded by the jittered fallback interval so
        //      they are pulled on their own cadence, never gated on a capable
        //      peer's watch;
        //    - no capable peers (or no peers): pure interval poll.
        let capable: Vec<usize> = links
            .iter()
            .enumerate()
            .filter(|(_, link)| link.poll_only_until.is_none())
            .map(|(i, _)| i)
            .collect();
        let any_poll_only = links.iter().any(|link| link.poll_only_until.is_some());

        if capable.is_empty() {
            tokio::time::sleep(jitter(interval)).await;
            continue;
        }

        // A watch that errors marks *only that peer* poll-only (with a
        // re-probe deadline); it never sleeps the interval on behalf of the
        // capable peers, and never short-circuits their wait.
        if legacy_v1 {
            let outcome = if any_poll_only {
                tokio::select! {
                    resolved = wait_for_any_legacy_watch(&links, &capable, WATCH_DEFAULT_WAIT) => Some(resolved),
                    _ = tokio::time::sleep(jitter(interval)) => None,
                }
            } else {
                Some(wait_for_any_legacy_watch(&links, &capable, WATCH_DEFAULT_WAIT).await)
            };
            match outcome {
                Some((idx, Err(e))) => {
                    eprintln!(
                        "watch {}: {e}; polling this peer until re-probe",
                        links[idx].peer_id
                    );
                    links[idx].poll_only_until = Some(Instant::now() + WATCH_REPROBE_INTERVAL);
                }
                Some((idx, Ok(head))) if head <= links[idx].legacy_cursor => {
                    tokio::time::sleep(WATCH_EMPTY_BACKOFF).await;
                }
                _ => {}
            }
        } else {
            let outcome = if any_poll_only {
                tokio::select! {
                    resolved = wait_for_any_relay_watch(&identity, &links, &capable, WATCH_DEFAULT_WAIT) => Some(resolved),
                    _ = tokio::time::sleep(jitter(interval)) => None,
                }
            } else {
                Some(
                    wait_for_any_relay_watch(&identity, &links, &capable, WATCH_DEFAULT_WAIT).await,
                )
            };
            match outcome {
                Some((idx, Err(e))) => {
                    eprintln!(
                        "relay watch {}: {e}; polling relay until re-probe",
                        links[idx].peer_id
                    );
                    links[idx].poll_only_until = Some(Instant::now() + WATCH_REPROBE_INTERVAL);
                }
                Some((idx, Ok(page)))
                    if !page.reset && page.head <= links[idx].relay_cursor.after =>
                {
                    tokio::time::sleep(WATCH_EMPTY_BACKOFF).await;
                }
                _ => {}
            }
        }
    }
}
