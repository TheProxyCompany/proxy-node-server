//! Cross-process and in-process provisioning locks.
//!
//! A warm permit has two halves: an in-process gate per project root, and a
//! lock file every process on the machine can see. Taking either half never
//! waits. The caller decides how long to keep asking, which is what keeps its
//! own deadline, its own heartbeat and its own failure report reachable - a
//! thread parked on a condition variable inside this module reaches none of
//! them.
//!
//! Order matters: the in-process gate is entered before the lock file is
//! written, so a caller that cannot start a provision never leaves a file
//! behind that every other caller and every operator reads as "a provision is
//! running".

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct WarmPermit {
    _in_process: GateGuard,
    lock_path: PathBuf,
    stop_refresher: Arc<AtomicBool>,
}

const WARM_LOCK_STALE: Duration = Duration::from_secs(30 * 60);
const WARM_LOCK_REFRESH: Duration = Duration::from_secs(5 * 60);
const WARM_LOCK_TICK: Duration = Duration::from_secs(5);

fn warm_lock_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    Path::new(&home).join(".proxy-worksites")
}

/// The in-process half. Entered by compare-and-set, never by waiting on a
/// condition variable, and released by its own guard on drop.
#[derive(Default)]
struct Gate {
    holder: Mutex<Option<u64>>,
    next_generation: AtomicU64,
}

impl Gate {
    fn try_enter(self: &Arc<Self>) -> Option<GateGuard> {
        let mut holder = self
            .holder
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if holder.is_some() {
            return None;
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        *holder = Some(generation);
        Some(GateGuard {
            gate: Arc::clone(self),
            generation,
        })
    }
}

struct GateGuard {
    gate: Arc<Gate>,
    generation: u64,
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        let mut holder = self
            .gate
            .holder
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // A generation somebody else took over is not ours to hand back.
        if *holder == Some(self.generation) {
            *holder = None;
        }
    }
}

enum LockFile {
    Claimed,
    Busy,
}

pub struct WarmLocks {
    lock_dir: PathBuf,
    gates: Mutex<std::collections::HashMap<String, Arc<Gate>>>,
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
            gates: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Take the provision permit for `project_root`, or answer `None` at once.
    ///
    /// Every step is a compare-and-set or an exclusive create, so this answers
    /// whether the pool is free or taken. It never parks the caller: a request
    /// that cannot start has to be able to say so, and a request parked in
    /// here cannot say anything at all.
    pub fn try_acquire(&self, project_root: &str) -> std::io::Result<Option<WarmPermit>> {
        let gate = {
            let mut gates = self
                .gates
                .lock()
                .map_err(|_| std::io::Error::other("warm lock gate map is poisoned"))?;
            Arc::clone(gates.entry(project_root.to_string()).or_default())
        };
        let Some(in_process) = gate.try_enter() else {
            return Ok(None);
        };
        let lock_path = self.lock_dir.join(lock_file_name(project_root));
        std::fs::create_dir_all(&self.lock_dir)?;
        match self.claim_lock_file(&lock_path)? {
            // `in_process` drops here, so a caller that loses the file
            // arbitration does not squat on the in-process gate.
            LockFile::Busy => return Ok(None),
            LockFile::Claimed => {}
        }
        let stop_refresher = Arc::new(AtomicBool::new(false));
        {
            let stop = Arc::clone(&stop_refresher);
            let lock_path = lock_path.clone();
            std::thread::spawn(move || {
                let mut since_refresh = Duration::ZERO;
                loop {
                    std::thread::sleep(WARM_LOCK_TICK);
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    since_refresh += WARM_LOCK_TICK;
                    if since_refresh < WARM_LOCK_REFRESH {
                        continue;
                    }
                    since_refresh = Duration::ZERO;
                    // Somebody reclaimed the file while this provision was
                    // still running: refreshing now would keep a lock this
                    // process no longer owns alive for the whole stale window.
                    if !names_this_process(&lock_path) {
                        return;
                    }
                    let _ = std::fs::write(&lock_path, format!("{}\n", std::process::id()));
                }
            });
        }
        Ok(Some(WarmPermit {
            _in_process: in_process,
            lock_path,
            stop_refresher,
        }))
    }

    fn claim_lock_file(&self, lock_path: &Path) -> std::io::Result<LockFile> {
        match create_exclusive(lock_path) {
            Ok(()) => Ok(LockFile::Claimed),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !self.abandoned(lock_path)? {
                    return Ok(LockFile::Busy);
                }
                match std::fs::remove_file(lock_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                match create_exclusive(lock_path) {
                    Ok(()) => Ok(LockFile::Claimed),
                    // Another caller reclaimed it first; it holds the pool now.
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        Ok(LockFile::Busy)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Whether the lock on disk belongs to nobody any more.
    ///
    /// Two ways to know. The process that wrote it is gone, which is the
    /// common one: a node killed mid-warm leaves its file behind, and waiting
    /// the whole stale window to notice strands every request behind a dead
    /// one. Or the file has not been refreshed for the stale window, so its
    /// owner stopped working even though its pid is still around.
    fn abandoned(&self, lock_path: &Path) -> std::io::Result<bool> {
        let age = match std::fs::metadata(lock_path) {
            Ok(metadata) => metadata.modified()?.elapsed().unwrap_or_default(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        };
        if age > WARM_LOCK_STALE {
            return Ok(true);
        }
        let writer = std::fs::read_to_string(lock_path)
            .ok()
            .and_then(|content| content.trim().parse::<u32>().ok());
        // Never reclaim a file this process wrote: the in-process gate, not a
        // pid comparison, is what settles that case.
        Ok(writer.is_some_and(|pid| pid != std::process::id() && !crate::ports::pid_alive(pid)))
    }
}

fn lock_file_name(project_root: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in project_root.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(".warm-{hash:016x}.lock")
}

fn names_this_process(lock_path: &Path) -> bool {
    std::fs::read_to_string(lock_path)
        .ok()
        .is_some_and(|content| content.trim() == std::process::id().to_string())
}

fn create_exclusive(lock_path: &Path) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)?;
    if let Err(error) = writeln!(file, "{}", std::process::id()) {
        drop(file);
        let _ = std::fs::remove_file(lock_path);
        return Err(error);
    }
    Ok(())
}

impl Drop for WarmPermit {
    fn drop(&mut self) {
        self.stop_refresher.store(true, Ordering::Relaxed);
        if names_this_process(&self.lock_path) {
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
