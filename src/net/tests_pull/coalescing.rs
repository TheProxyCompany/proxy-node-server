use super::*;
use crate::identity::DeviceId;
use crate::net::{PullAdmission, apply_pull_page};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
struct Recorder {
    catchup: bool,
    stop_at: Option<usize>,
    reject_progress: bool,
    writing: AtomicBool,
    coverage: Mutex<Vec<Hlc>>,
    cursors: Mutex<Vec<u64>>,
}

impl MeshPullSocket for Recorder {
    type Error = String;

    fn protocol_error(message: impl Into<String>) -> String {
        message.into()
    }

    fn catchup_drain_active(&self) -> bool {
        self.catchup
    }

    fn advance_local_coverage(&self, _: &DeviceId, key: OrderKey) -> Result<(), String> {
        assert!(self.writing.load(Ordering::Acquire), "unguarded coverage");
        self.coverage.lock().unwrap().push(key.hlc);
        Ok(())
    }

    fn save_relay_cursor(&self, _: &DeviceId, cursor: RelayCursor) -> Result<(), String> {
        assert!(self.writing.load(Ordering::Acquire), "unguarded cursor");
        if self.reject_progress && cursor.after > 0 {
            return Err("cursor not saved".into());
        }
        self.cursors.lock().unwrap().push(cursor.after);
        Ok(())
    }

    async fn commit_local_coverage(
        &self,
        _: &DeviceId,
        origin: &DeviceId,
        key: OrderKey,
    ) -> Result<(), String> {
        self.writing.store(true, Ordering::Release);
        let result = self.advance_local_coverage(origin, key);
        self.writing.store(false, Ordering::Release);
        result
    }

    async fn commit_relay_cursor(
        &self,
        peer: &DeviceId,
        cursor: RelayCursor,
    ) -> Result<(), String> {
        self.writing.store(true, Ordering::Release);
        let result = self.save_relay_cursor(peer, cursor);
        self.writing.store(false, Ordering::Release);
        result
    }

    async fn admit_ops<Callback>(
        &self,
        _: &DeviceId,
        ops: &[SignedOp],
        _: bool,
        _: bool,
        mut after_quantum: Callback,
    ) -> Result<PullAdmission<String>, String>
    where
        Callback: FnMut(usize, usize) -> Result<(), String> + Send,
    {
        let admitted = self.stop_at.unwrap_or(ops.len()).min(ops.len());
        for count in 1..=admitted {
            self.writing.store(true, Ordering::Release);
            after_quantum(count, count.min(3))?;
            self.writing.store(false, Ordering::Release);
        }
        Ok(PullAdmission {
            admitted,
            claim_safe: admitted.min(3),
            error: (admitted < ops.len()).then(|| "batch stopped".into()),
        })
    }
}

fn fixture() -> (DeviceId, PullPage) {
    let signer = DeviceIdentity::generate();
    let encoded = |seq| {
        let operation = seal_kv_op(&signer, seq, "test", b"value");
        STANDARD.encode(operation.to_bytes().unwrap())
    };
    let page = PullPage {
        version: PULL_VERSION,
        epoch: encode_hex(&[2; 32]),
        reset: false,
        floor: 0,
        backfill: (1..=4).map(|seq| (seq * 10, encoded(seq))).collect(),
        keyed: (5..=8).map(encoded).collect(),
        next_relay_seq: 50,
        head_seq: 50,
        resume: None,
        complete: true,
        snapshot_recommended: false,
        store: None,
    };
    (signer.device_id(), page)
}

#[tokio::test]
async fn catchup_and_live_persist_only_claim_safe_progress() {
    let (peer, page) = fixture();
    for catchup in [false, true] {
        let recorder = Recorder {
            catchup,
            ..Default::default()
        };
        let mut cursor = None;
        assert_eq!(
            apply_pull_page(&recorder, &peer, &mut cursor, &page, false)
                .await
                .unwrap(),
            8
        );
        assert_eq!(cursor.unwrap().after, 50);
        let coverage = if catchup {
            vec![Hlc(7)]
        } else {
            vec![Hlc(5), Hlc(6), Hlc(7)]
        };
        let cursors = if catchup {
            vec![0, 50]
        } else {
            vec![0, 10, 20, 30, 40, 50]
        };
        assert_eq!(*recorder.coverage.lock().unwrap(), coverage);
        assert_eq!(*recorder.cursors.lock().unwrap(), cursors);
    }
}

#[tokio::test]
async fn failed_backfill_commits_only_the_admitted_prefix() {
    let (peer, mut page) = fixture();
    page.keyed.clear();
    for stop_at in 0..4 {
        let recorder = Recorder {
            catchup: true,
            stop_at: Some(stop_at),
            ..Default::default()
        };
        let mut cursor = None;
        assert_eq!(
            apply_pull_page(&recorder, &peer, &mut cursor, &page, false)
                .await
                .unwrap_err(),
            "batch stopped"
        );
        let position = stop_at as u64 * 10;
        assert_eq!(cursor.unwrap().after, position);
        assert_eq!(recorder.cursors.lock().unwrap().last(), Some(&position));
    }
}

#[tokio::test]
async fn failed_persistence_does_not_advance_in_memory_cursor() {
    let (peer, mut page) = fixture();
    page.keyed.clear();
    for stop_at in [Some(2), None] {
        let recorder = Recorder {
            catchup: true,
            reject_progress: true,
            stop_at,
            ..Default::default()
        };
        let mut cursor = None;
        assert_eq!(
            apply_pull_page(&recorder, &peer, &mut cursor, &page, false)
                .await
                .unwrap_err(),
            "cursor not saved"
        );
        assert_eq!(cursor.unwrap().after, 0);
    }
}
