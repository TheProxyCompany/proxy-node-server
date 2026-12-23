use std::io::{self, Read};
use std::os::fd::AsRawFd;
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

fn terminate(mut child: Child) {
    signal(child.id() as libc::pid_t, libc::SIGKILL);
    let _ = child.kill();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(100) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    // Consent may outlive SIGKILL. Reap later without retaining either pipe.
    if let Err(error) = std::thread::Builder::new().spawn(move || {
        while let Ok(None) = child.try_wait() {
            std::thread::sleep(Duration::from_millis(250));
        }
    }) {
        tracing::warn!(%error, "cannot start worksite reaper");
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
        .args(["-c", "core.fsmonitor=false", "-C"])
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
    capture(&mut command, timeout)
}

pub fn capture(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    capture_until(command, deadline(Instant::now() + timeout))
}

pub(in crate::worksite) fn deadline(end: Instant) -> Instant {
    DEADLINE.get().map_or(end, |outer| outer.min(end))
}

pub(in crate::worksite) fn capture_until(
    command: &mut Command,
    end: Instant,
) -> io::Result<Output> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    if Instant::now() >= end {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = drain(&mut child, end);
    if result.is_err() {
        terminate(child);
    }
    result
}

fn drain(child: &mut Child, deadline: Instant) -> io::Result<Output> {
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let mut pipes = [out.as_raw_fd(), err.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let streams: [&mut dyn Read; 2] = [&mut out, &mut err];
    let mut buffers = [Vec::new(), Vec::new()];
    let mut chunk = [0; 16384];
    // Keep the leader waitable until EOF so the group id cannot be reused.
    while Instant::now() < deadline {
        if pipes.iter().all(|pipe| pipe.fd < 0) {
            if let Some(status) = child.try_wait()? {
                let [stdout, stderr] = buffers;
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        if unsafe { libc::poll(pipes.as_mut_ptr(), 2, ms) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        for (index, pipe) in pipes.iter_mut().enumerate() {
            if pipe.revents == 0 {
                continue;
            }
            match streams[index].read(&mut chunk) {
                Ok(0) => pipe.fd = -1,
                Ok(n) => buffers[index].extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
