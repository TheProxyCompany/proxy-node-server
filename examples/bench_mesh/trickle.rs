use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proxy_node_server::harness::MeshNode;
use proxy_node_server::{
    DeviceId, KvOp, KvStore, OpId, Store, WATCH_DEFAULT_WAIT, learn_devices, sync_once,
};

use super::{Args, Peer, TS_BYTES};

/// UNIX wall-clock time in nanoseconds -- the reference both the committer (embed)
/// and the receiver (arrival) read, so one-way delay needs no clock handshake.
fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_nanos()
}

/// Block until some peer's `/watch` reports its head moved (push delivery) or
/// `fallback` elapses, whichever comes first -- replacing the fixed 150ms pull
/// cadence. During active trickle every peer commits continuously, so a watch
/// resolves in ~1 RTT and drives the next pull immediately; `fallback` only
/// bounds idle loop wakeups (so the drain-deadline check still runs) and never
/// dominates while ops are flowing. Dependency-free `select_all` over the peers'
/// watch futures, each of which already carries its own bounded timeout.
///
/// Per-link, mirroring the daemon's pull loop: only a *successful* watch (a head
/// move or clean hold-window close) resolves the wait. A peer whose watch errors
/// (e.g. a pre-push 404) is dropped from the race rather than short-circuiting it,
/// so one errored link cannot busy-spin the loop; if every link errors, the
/// `fallback` sleep bounds the wait.
async fn wait_for_push(peers: &[Peer], wait: Duration, fallback: Duration) {
    if peers.is_empty() {
        tokio::time::sleep(fallback).await;
        return;
    }
    let mut futures: Vec<_> = peers
        .iter()
        .map(|p| Some((p.cursor, Box::pin(p.source.watch_head(p.cursor, wait)))))
        .collect();
    let any = std::future::poll_fn(|cx| {
        for slot in futures.iter_mut() {
            if let Some((cursor, future)) = slot {
                match future.as_mut().poll(cx) {
                    // A head strictly past our cursor is real new data: resolve
                    // the race so the caller pulls it now.
                    Poll::Ready(Ok(head)) if head > *cursor => return Poll::Ready(()),
                    // Ok with no new head (hold-window close, or an over-capacity
                    // server shedding the park and echoing the current head), or an
                    // error (a pre-push 404): stop waiting on this peer instead of
                    // letting an empty reply resolve the race and spin the loop. If
                    // every link goes quiet, the `fallback` sleep below bounds the
                    // wait -- the shared empty-watch backoff, expressed as this
                    // benchmark's own fallback window.
                    Poll::Ready(_) => *slot = None,
                    Poll::Pending => {}
                }
            }
        }
        Poll::Pending
    });
    tokio::select! {
        _ = any => {}
        _ = tokio::time::sleep(fallback) => {}
    }
}

/// Nearest-rank percentile over an already-sorted ascending slice. Empty → 0.
fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Trickle mode: commit a timestamped op every `--trickle-ms` for
/// `--duration-secs` while the pull loop runs concurrently, timing each remote
/// op's propagation delay from its embedded commit time to local arrival.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_trickle(
    node: &Arc<MeshNode>,
    peers: &mut [Peer],
    args: &Args,
    settle: Duration,
    self_hex: &str,
    startup_ms: f64,
    peers_ready_ms: f64,
    samples: &Arc<Mutex<Vec<(f64, f64)>>>,
    stop: &Arc<AtomicBool>,
    sampler: tokio::task::JoinHandle<()>,
) {
    let self_device: DeviceId = node.identity.device_id();
    let trickle = Duration::from_millis(args.trickle_ms.max(1));
    let payload_bytes = args.payload_bytes.max(TS_BYTES);
    // Commit count is fixed from duration/interval, so every node running the
    // same params sends the same number -- the symmetric expectation "never
    // received" is measured against.
    let n_commits = ((args.duration_secs * 1000) / args.trickle_ms.max(1)).max(1) as usize;

    // Committer task: one Put every `trickle`, value = commit wall time (UNIX
    // nanos, big-endian) in the leading TS_BYTES, then zero padding.
    let sent = Arc::new(AtomicUsize::new(0));
    let commits_done = Arc::new(AtomicBool::new(false));
    let committer = {
        let node = node.clone();
        let sent = sent.clone();
        let commits_done = commits_done.clone();
        let label = args.label.clone();
        tokio::spawn(async move {
            for i in 0..n_commits {
                let mut value = vec![0u8; payload_bytes];
                value[..TS_BYTES].copy_from_slice(&unix_nanos().to_be_bytes());
                node.commit(&KvOp::Put {
                    key: format!("{label}/t{i}"),
                    value,
                });
                sent.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(trickle).await;
            }
            commits_done.store(true, Ordering::Relaxed);
        })
    };

    // Delivery is now push: the pull loop blocks on peers' `/watch` rather than a
    // fixed cadence, so `pull_loop_ms` reports the watch hold window, not a poll
    // period, and `delivery` records the mode.
    let watch_ms = WATCH_DEFAULT_WAIT.as_millis();
    println!(
        "{{\"event\":\"trickle_start\",\"label\":\"{}\",\"n_commits\":{n_commits},\
\"trickle_ms\":{},\"duration_secs\":{},\"payload_bytes\":{payload_bytes},\
\"delivery\":\"push\",\"pull_loop_ms\":{watch_ms}}}",
        args.label, args.trickle_ms, args.duration_secs
    );

    let template = KvStore::new();
    let mut seen: HashSet<OpId> = HashSet::new();
    let mut last_len = 0usize;
    let mut latencies: Vec<f64> = Vec::new();
    let mut received: HashMap<String, usize> = HashMap::new();
    let mut last_progress = Instant::now();
    let mut drain_deadline: Option<Instant> = None;

    loop {
        for peer in peers.iter_mut() {
            if let Err(e) = sync_once(
                &peer.source,
                &node.registry,
                &node.clock,
                &node.log,
                &node.store,
                &mut peer.cursor,
                None,
            )
            .await
            {
                eprintln!("pull {}: {e}", peer.base);
                let _ = learn_devices(&peer.source, &node.registry).await;
            }
            if let Ok(head) = peer.source.fetch_head().await {
                peer.last_head = head;
            }
        }

        // Pick up ops applied since the last pass. The log is append-only, so a
        // length change is the cheap gate; on a change we diff against `seen`
        // rather than `since(cursor)` because concurrent peers interleave by HLC
        // and a remote op can land below the current head. `arrival_ns` is read
        // once, right after the pull round, as the ops' local arrival time.
        let arrival_ns = unix_nanos();
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut authors: Vec<String> = Vec::new();
        {
            let log = node.log.lock().unwrap();
            let len = log.len();
            if len != last_len {
                for op in log.iter() {
                    if seen.insert(op.id) && op.body.device != self_device {
                        authors.push(op.body.device.to_hex());
                        batch.push(op.body.payload.clone());
                    }
                }
                last_len = len;
            }
        }
        for (payload, author) in batch.into_iter().zip(authors) {
            if let Ok(KvOp::Put { value, .. }) = template.decode(&payload)
                && value.len() >= TS_BYTES
            {
                let mut ts = [0u8; TS_BYTES];
                ts.copy_from_slice(&value[..TS_BYTES]);
                let commit_ns = u128::from_be_bytes(ts);
                latencies.push(arrival_ns.saturating_sub(commit_ns) as f64 / 1e6);
            }
            *received.entry(author).or_default() += 1;
        }

        if last_progress.elapsed() >= Duration::from_secs(5) {
            let mut sorted = latencies.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let recv_total: usize = received.values().sum();
            println!(
                "{{\"event\":\"progress\",\"label\":\"{}\",\"sent\":{},\"received\":{recv_total},\
\"p50_ms\":{:.3},\"p95_ms\":{:.3}}}",
                args.label,
                sent.load(Ordering::Relaxed),
                percentile(&sorted, 0.50),
                percentile(&sorted, 0.95),
            );
            last_progress = Instant::now();
        }

        // After the last commit, drain the tail for 2*settle before summarizing.
        if commits_done.load(Ordering::Relaxed) {
            let deadline = *drain_deadline.get_or_insert_with(|| Instant::now() + 2 * settle);
            if Instant::now() >= deadline {
                break;
            }
        }
        // Push delivery: block on peers' `/watch` instead of a 150ms poll. The
        // fallback bounds idle wakeups so the drain-deadline check keeps running.
        wait_for_push(peers, WATCH_DEFAULT_WAIT, Duration::from_millis(200)).await;
    }

    let _ = committer.await;
    let sent_total = sent.load(Ordering::Relaxed);

    stop.store(true, Ordering::Relaxed);
    let _ = sampler.await;

    let mut sorted = latencies.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);
    let p99 = percentile(&sorted, 0.99);
    let max = sorted.last().copied().unwrap_or(0.0);

    let received_total: usize = received.values().sum();
    let never_total: usize = peers
        .iter()
        .map(|p| sent_total.saturating_sub(received.get(&p.device_hex).copied().unwrap_or(0)))
        .sum();

    let peers_json = peers
        .iter()
        .map(|p| {
            let recv = received.get(&p.device_hex).copied().unwrap_or(0);
            let never = sent_total.saturating_sub(recv);
            let drained = p.cursor >= p.last_head;
            format!(
                "{{\"base\":\"{}\",\"device\":\"{}\",\"received\":{recv},\
\"never_received\":{never},\"drained\":{drained}}}",
                p.base, p.device_hex
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    let rss_json = samples
        .lock()
        .unwrap()
        .iter()
        .map(|(t, mb)| format!("{{\"t_ms\":{t:.1},\"mb\":{mb:.2}}}"))
        .collect::<Vec<_>>()
        .join(",");

    println!(
        "{{\"event\":\"summary\",\"mode\":\"trickle\",\"label\":\"{}\",\"device\":\"{}\",\
\"startup_ms\":{startup_ms:.3},\"peers_ready_ms\":{peers_ready_ms:.3},\
\"trickle_ms\":{},\"duration_secs\":{},\"payload_bytes\":{payload_bytes},\
\"delivery\":\"push\",\"pull_loop_ms\":{watch_ms},\
\"sent\":{sent_total},\"received\":{received_total},\"never_received\":{never_total},\
\"latency_p50_ms\":{p50:.3},\"latency_p95_ms\":{p95:.3},\"latency_p99_ms\":{p99:.3},\
\"latency_max_ms\":{max:.3},\
\"clock_note\":\"latency = arrival_wall - embedded_commit_wall (UNIX nanos); tailnet Macs run NTP, so ~ms skew is acceptable at ~hundreds-of-ms latencies\",\
\"peers\":[{peers_json}],\"rss_mb\":[{rss_json}]}}",
        args.label, self_hex, args.trickle_ms, args.duration_secs
    );
}
