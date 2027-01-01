use super::*;
use crate::identity::DeviceId;
use crate::net::PullAdmission;
use std::time::Duration;

struct ObservedSocket<'a> {
    inner: OpLogPullSocket<'a, KvStore>,
    progress: Mutex<Vec<(u64, usize, u64)>>,
}

impl MeshPullSocket for ObservedSocket<'_> {
    type Error = String;

    fn protocol_error(message: impl Into<String>) -> String {
        message.into()
    }

    fn local_identity(&self) -> &DeviceIdentity {
        self.inner.local_identity()
    }

    fn next_hlc(&self) -> Hlc {
        self.inner.next_hlc()
    }

    fn known_origins(&self) -> Result<Vec<DeviceId>, String> {
        self.inner.known_origins()
    }

    fn local_coverage(&self) -> Result<CoverageVector, String> {
        self.inner.local_coverage()
    }

    fn save_relay_cursor(&self, peer: &DeviceId, cursor: RelayCursor) -> Result<(), String> {
        self.inner.save_relay_cursor(peer, cursor)
    }

    fn admit_ops<F>(
        &self,
        peer: &DeviceId,
        ops: &[SignedOp],
        skip_unattested: bool,
        enforce_vouch: bool,
        after_quantum: F,
    ) -> impl Future<Output = Result<PullAdmission<String>, String>> + Send
    where
        Self: Sync,
        F: FnMut(usize, usize) -> Result<(), String> + Send,
    {
        // Observe the live store at the first ordinary backfill write, not just
        // the final materialized state (which is identical with the old order).
        if ops.first().is_some_and(|op| op.body.hlc == Hlc(1)) {
            let store = self.inner.store.lock().unwrap();
            assert!(store.get("1").is_none());
            assert_eq!(store.len(), PULL_PAGE_LIMIT_MAX as usize);
            assert_eq!(self.inner.cursors.lock().unwrap()[peer].after, 0);
        }
        self.inner
            .admit_ops(peer, ops, skip_unattested, enforce_vouch, after_quantum)
    }

    fn on_pull_page_applied(&self, peer: &DeviceId, _: &PullPage, pages: u64, total: usize) {
        let after = self.inner.cursors.lock().unwrap()[peer].after;
        self.progress.lock().unwrap().push((pages, total, after));
    }
}

#[tokio::test]
async fn catchup_applies_newest_window_before_oldest_backfill() {
    let server = Arc::new(DeviceIdentity::generate());
    let client = DeviceIdentity::generate();
    let peer = server.device_id();
    let limit = PULL_PAGE_LIMIT_MAX as usize;
    let head = limit + 1;
    let mut log = OpLog::new();
    for seq in 1..=head {
        log.append(seal_kv_op(&server, seq as u64, &seq.to_string(), b"v"));
    }
    let epoch = log.relay_state().epoch;
    // All arrivals are at or below the known origin watermark, so the real
    // relay serves them on the positional backfill channel, not the keyed one.
    let coverage = Mutex::new(CoverageVector(BTreeMap::from([(
        peer,
        log.head().unwrap(),
    )])));
    let mut devices = DeviceRegistry::new();
    devices.insert_key(*client.verifying_key());
    devices.insert_key(*server.verifying_key());
    let registry = Arc::new(Mutex::new(devices));
    let app = pull_router(ServeState::new(
        server.clone(),
        Arc::new(Mutex::new(log)),
        registry.clone(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let source =
        HttpPullSource::new(format!("http://{addr}")).with_timeout(Duration::from_secs(30));
    let socket = ObservedSocket {
        inner: OpLogPullSocket {
            identity: &client,
            clock: &NodeClock::new(&client.device_id()),
            registry: &registry,
            log: &Mutex::new(OpLog::new()),
            store: &Mutex::new(KvStore::new()),
            cursors: &Mutex::new(BTreeMap::new()),
            coverage: &coverage,
        },
        progress: Mutex::default(),
    };
    let mut cursor = None;
    let outcome = drain_pull_pages(
        &socket,
        &source,
        &peer,
        &server.public_key_sec1(),
        &mut cursor,
        false,
        false,
    )
    .await
    .unwrap();
    relay.abort();

    // Progress counts admissions: backfill intentionally revisits the preview.
    // The final empty confirmation page must not add another admission.
    assert_eq!(outcome, PullOutcome::Applied(limit + head));
    assert_eq!(
        *socket.progress.lock().unwrap(),
        [
            (1, 2 * limit, limit as u64),
            (2, limit + head, head as u64),
            (3, limit + head, head as u64)
        ]
    );
    assert_eq!(cursor, Some(RelayCursor::new(epoch, head as u64)));
    assert_eq!(
        socket.inner.cursors.lock().unwrap().get(&peer),
        cursor.as_ref()
    );
    let arrivals = socket.inner.log.lock().unwrap().relay_page(0, usize::MAX);
    assert!(
        arrivals
            .entries
            .iter()
            .map(|row| row.op.body.hlc.0)
            .eq((2..=head as u64).chain([1])),
        "every op must land once, in head-window then backfill order"
    );
    let store = socket.inner.store.lock().unwrap();
    assert_eq!(store.len(), head);
    for seq in 1..=head {
        assert_eq!(
            store.get(&seq.to_string()),
            Some(b"v".as_slice()),
            "missing op {seq}"
        );
    }
}
