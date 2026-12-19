use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

thread_local! {
    static DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

pub fn with_deadline<T>(deadline: Instant, operation: impl FnOnce() -> T) -> T {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.set(self.0);
        }
    }
    let _restore = Restore(DEADLINE.replace(Some(
        DEADLINE.get().map_or(deadline, |outer| outer.min(deadline)),
    )));
    operation()
}

struct Group(Child, bool);

#[cfg(unix)]
fn signal(group: libc::pid_t, signal: i32) {
    if unsafe { libc::killpg(group, signal) } == 0 {
        return;
    }
    #[cfg(target_os = "macos")]
    if io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        #[link(name = "proc")]
        unsafe extern "C" {
            fn proc_listpgrppids(
                pgrpid: libc::pid_t,
                buffer: *mut libc::c_void,
                buffersize: i32,
            ) -> i32;
        }
        let mut members = vec![0i32; 128];
        let count = loop {
            let bytes = std::mem::size_of_val(members.as_slice()) as i32;
            let used = unsafe { proc_listpgrppids(group, members.as_mut_ptr().cast(), bytes) };
            if used <= 0 {
                break 0;
            }
            if (used as usize) < members.len() {
                break used as usize;
            }
            members.resize(members.len() * 2, 0);
        };
        let mut signaled = false;
        for &pid in &members[..count] {
            if pid > 0 && unsafe { libc::getpgid(pid) } == group {
                unsafe {
                    libc::kill(pid, signal);
                }
                signaled = true;
            }
        }
        if !signaled {
            unsafe {
                libc::kill(group, signal);
            }
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.1 {
            return;
        }
        #[cfg(unix)]
        {
            let group = self.0.id() as libc::pid_t;
            signal(group, libc::SIGTERM);
            std::thread::sleep(Duration::from_millis(100));
            signal(group, libc::SIGKILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn run(
    cwd: &Path,
    args: &[&str],
    timeout: Duration,
    lower_priority: bool,
) -> io::Result<Output> {
    let mut command = if lower_priority && Path::new("/usr/sbin/taskpolicy").exists() {
        let mut command = Command::new("/usr/sbin/taskpolicy");
        command.args(["-b", "git"]);
        command
    } else {
        Command::new("git")
    };
    command
        .arg("-C")
        .arg(cwd)
        .args([
            "-c",
            "http.lowSpeedLimit=1000",
            "-c",
            "http.lowSpeedTime=15",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/usr/bin/false")
        .env("GCM_INTERACTIVE", "never")
        .env("GIT_OPTIONAL_LOCKS", "0");
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        command.env(
            "GIT_SSH_COMMAND",
            "ssh -o BatchMode=yes -o ConnectTimeout=10",
        );
    }
    capture(command, timeout)
}

pub(super) fn capture(mut command: Command, timeout: Duration) -> io::Result<Output> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let started = Instant::now();
    let timeout = DEADLINE.get().map_or(timeout, |end| {
        timeout.min(end.saturating_duration_since(started))
    });
    if timeout.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut child = Group(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
        false,
    );
    let out = child.0.stdout.take().unwrap();
    let err = child.0.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for (index, mut stream) in [Box::new(out) as Box<dyn Read + Send>, Box::new(err)]
        .into_iter()
        .enumerate()
    {
        let tx = tx.clone();
        std::thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            let result = stream.read_to_end(&mut bytes).map(|_| bytes);
            let _ = tx.send((index, result));
        })?;
    }
    drop(tx);
    let mut buffers = [Vec::new(), Vec::new()];
    // Keep the leader waitable until both writers close, even when it exits first.
    for _ in 0..2 {
        let (index, bytes) = rx
            .recv_timeout(timeout.saturating_sub(started.elapsed()))
            .map_err(|_| io::ErrorKind::TimedOut)?;
        buffers[index] = bytes?;
    }
    loop {
        if let Some(status) = child.0.try_wait()? {
            let [stdout, stderr] = buffers;
            child.1 = true;
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        if started.elapsed() >= timeout {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
