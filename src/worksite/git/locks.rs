//! Cross-process and in-process provisioning locks.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct WarmPermit {
    _in_process: worktrunk::sync::SemaphoreGuard,
    lock_path: PathBuf,
    stop_refresher: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

const WARM_LOCK_STALE: Duration = Duration::from_secs(30 * 60);
const WARM_LOCK_REFRESH: Duration = Duration::from_secs(5 * 60);

fn warm_lock_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    Path::new(&home).join(".proxy-worksites")
}

pub struct WarmLocks {
    lock_dir: PathBuf,
    semaphores: std::sync::Mutex<std::collections::HashMap<String, worktrunk::sync::Semaphore>>,
}

impl Default for WarmLocks {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmLocks {
    pub fn new() -> Self {
        Self::with_lock_dir(warm_lock_dir())
    }

    pub fn with_lock_dir(lock_dir: PathBuf) -> Self {
        WarmLocks {
            lock_dir,
            semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn try_acquire(&self, project_root: &str) -> std::io::Result<Option<WarmPermit>> {
        let semaphore = {
            let mut map = self
                .semaphores
                .lock()
                .map_err(|_| std::io::Error::other("warm lock map is poisoned"))?;
            map.entry(project_root.to_string())
                .or_insert_with(|| worktrunk::sync::Semaphore::new(1))
                .clone()
        };
        let digest = {
            let mut hash: u64 = 0xcbf29ce484222325;
            for byte in project_root.as_bytes() {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            format!("{hash:016x}")
        };
        let lock_path = self.lock_dir.join(format!(".warm-{digest}.lock"));
        std::fs::create_dir_all(&self.lock_dir)?;
        match try_lock_file(&lock_path) {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(error) => return Err(error),
        }
        let stop_refresher = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let stop = std::sync::Arc::clone(&stop_refresher);
            let lock_path = lock_path.clone();
            std::thread::spawn(move || {
                let mut since_refresh = Duration::ZERO;
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    since_refresh += Duration::from_secs(5);
                    if since_refresh >= WARM_LOCK_REFRESH {
                        since_refresh = Duration::ZERO;
                        let _ = std::fs::write(&lock_path, format!("{}\n", std::process::id()));
                    }
                }
            });
        }
        Ok(Some(WarmPermit {
            _in_process: semaphore.acquire(),
            lock_path,
            stop_refresher,
        }))
    }
}

fn try_lock_file(lock_path: &Path) -> std::io::Result<bool> {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(mut file) => {
            if let Err(error) = writeln!(file, "{}", std::process::id()) {
                drop(file);
                let _ = std::fs::remove_file(lock_path);
                return Err(error);
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = match std::fs::metadata(lock_path) {
                Ok(metadata) => metadata
                    .modified()?
                    .elapsed()
                    .is_ok_and(|age| age > WARM_LOCK_STALE),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return try_lock_file(lock_path);
                }
                Err(error) => return Err(error),
            };
            if stale {
                std::fs::remove_file(lock_path)?;
                return try_lock_file(lock_path);
            }
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

impl Drop for WarmPermit {
    fn drop(&mut self) {
        self.stop_refresher
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let ours = std::fs::read_to_string(&self.lock_path)
            .ok()
            .is_some_and(|content| content.trim() == std::process::id().to_string());
        if ours {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The lock file name is derived the way the engine derives it, so these
    /// tests can plant and read a flag without reaching inside a claim.
    fn lock_path(dir: &Path, project_root: &str) -> PathBuf {
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in project_root.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        dir.join(format!(".warm-{hash:016x}.lock"))
    }

    fn pid_of_a_reaped_child() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// A request accepted while a lost dispatcher still holds the in-process
    /// half has to come back with an answer, because that answer is what lets
    /// its caller report the request as failed. Parked inside `try_acquire`,
    /// the caller never reaches its deadline, its heartbeat or its failed row,
    /// and the file it is sitting on tells every other caller the pool is busy.
    #[test]
    fn a_claim_answers_when_a_lost_dispatcher_still_holds_the_in_process_half() {
        let dir = tempfile::tempdir().unwrap();
        let locks = Arc::new(WarmLocks::with_lock_dir(dir.path().to_path_buf()));
        let held = locks.try_acquire("/repo").unwrap().expect("first claim");
        // The dispatcher that took this permit never came back: it does not
        // drop it, and its lock file is already gone.
        std::fs::remove_file(lock_path(dir.path(), "/repo")).unwrap();
        std::mem::forget(held);
        let (sender, answer) = std::sync::mpsc::channel();
        {
            let locks = Arc::clone(&locks);
            std::thread::spawn(move || {
                let _ = sender.send(locks.try_acquire("/repo").map(|permit| permit.is_none()));
            });
        }
        let answered = answer.recv_timeout(Duration::from_secs(5)).expect(
            "the claim never returned, so its caller can never report the request as failed",
        );
        assert!(
            answered.expect("the claim errored"),
            "the claim should be answered busy, not parked and not handed a permit"
        );
        assert!(
            !lock_path(dir.path(), "/repo").exists(),
            "a caller that cannot start a provision must not leave a lock file behind"
        );
    }

    /// A flag whose writer no longer exists is not work in progress. Discard
    /// it now rather than refusing to touch the site for half an hour.
    #[test]
    fn a_lock_left_by_a_dead_process_is_discarded_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let dead = pid_of_a_reaped_child();
        std::fs::write(lock_path(dir.path(), "/repo"), format!("{dead}\n")).unwrap();
        let permit = WarmLocks::with_lock_dir(dir.path().to_path_buf())
            .try_acquire("/repo")
            .unwrap()
            .expect("a lock written by a process that no longer exists must not hold the pool");
        assert_eq!(
            std::fs::read_to_string(lock_path(dir.path(), "/repo"))
                .unwrap()
                .trim(),
            std::process::id().to_string(),
            "the claim that discarded the dead lock should have written its own pid"
        );
        drop(permit);
    }

    /// A claim whose dispatcher is lost is retried, not abandoned: the retry
    /// keeps getting a real answer and takes the pool instead of running out
    /// of attempts behind a dispatcher that is gone.
    #[test]
    fn a_claim_whose_dispatcher_is_gone_is_retried_until_it_wins() {
        let dir = tempfile::tempdir().unwrap();
        let dead = pid_of_a_reaped_child();
        std::fs::write(lock_path(dir.path(), "/repo"), format!("{dead}\n")).unwrap();
        let locks = WarmLocks::with_lock_dir(dir.path().to_path_buf());
        let mut refusals = 0;
        let permit = loop {
            match locks.try_acquire("/repo") {
                Ok(Some(permit)) => break permit,
                Ok(None) => refusals += 1,
                Err(error) => panic!("the retried claim errored: {error}"),
            }
            assert!(
                refusals < 50,
                "the claim was refused fifty times running behind a dispatcher that is gone"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            refusals <= 1,
            "the claim behind a dead dispatcher should be taken on the first or second try"
        );
        drop(permit);
    }
}
