use std::future::Future;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proxy_node_server::{
    DeviceId, DeviceIdentity, HttpPullSource, OrderKey, RelayCursor, RelayPage, TransportError,
};

/// How long a peer stays poll-only after its selected protocol's `/watch`
/// errors before the loop re-probes it. Relay errors never select v1.
pub(super) const WATCH_REPROBE_INTERVAL: Duration = Duration::from_secs(300);

/// One resolved peer to pull from: its client, device id, resume cursor, and
/// per-link watch capability. `poll_only_until` is `None` while the peer is
/// treated as push-capable (included in the `/watch` race); `Some(deadline)`
/// after its selected `/watch` errored, so it is pulled with the same protocol
/// on the fallback interval until `deadline`, when its watch is re-probed.
pub(super) struct Link {
    pub(super) source: HttpPullSource,
    pub(super) peer_id: DeviceId,
    pub(super) peer_key: [u8; 33],
    pub(super) relay_cursor: RelayCursor,
    pub(super) legacy_cursor: OrderKey,
    pub(super) poll_only_until: Option<Instant>,
}

/// Race the `/watch` of the currently push-capable links (indices into
/// `links`), resolving as soon as the first responds -- a head change (new ops
/// to pull), a clean hold-window close, or an error (e.g. 404 on a pre-push
/// peer). Returns `(link index, result)` so the caller can mark exactly the
/// peer that answered. `capable` must be non-empty; each `watch_head` future
/// carries its own bounded timeout, so one always resolves. Dependency-free
/// `select_all`.
pub(super) async fn wait_for_any_legacy_watch(
    links: &[Link],
    capable: &[usize],
    wait: Duration,
) -> (usize, Result<OrderKey, TransportError>) {
    let mut futures: Vec<_> = capable
        .iter()
        .map(|&i| {
            (
                i,
                Box::pin(links[i].source.watch_head(links[i].legacy_cursor, wait)),
            )
        })
        .collect();
    std::future::poll_fn(|cx| {
        for (i, future) in futures.iter_mut() {
            if let Poll::Ready(result) = future.as_mut().poll(cx) {
                return Poll::Ready((*i, result));
            }
        }
        Poll::Pending
    })
    .await
}

pub(super) async fn wait_for_any_relay_watch(
    identity: &DeviceIdentity,
    links: &[Link],
    capable: &[usize],
    wait: Duration,
) -> (usize, Result<RelayPage, TransportError>) {
    let mut futures: Vec<_> = capable
        .iter()
        .map(|&i| {
            (
                i,
                Box::pin(links[i].source.watch_relay_head(
                    identity,
                    links[i].peer_id,
                    &links[i].peer_key,
                    links[i].relay_cursor,
                    wait,
                )),
            )
        })
        .collect();
    std::future::poll_fn(|cx| {
        for (i, future) in futures.iter_mut() {
            if let Poll::Ready(result) = future.as_mut().poll(cx) {
                return Poll::Ready((*i, result));
            }
        }
        Poll::Pending
    })
    .await
}

/// Reconnect jitter in `0.5..1.5 × base`, so N daemons that all lost a
/// restarting peer do not re-probe it in lockstep. Uses wall-clock nanos as
/// cheap entropy -- no rng dependency for a coarse spread.
pub(super) fn jitter(base: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    base.mul_f64(0.5 + f64::from(nanos) / f64::from(u32::MAX))
}
