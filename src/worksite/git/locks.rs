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
