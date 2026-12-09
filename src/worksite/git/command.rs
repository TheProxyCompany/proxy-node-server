use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub(super) fn run_git(
    cwd: &Path,
    args: &[&str],
    timeout: Duration,
    lower_priority: bool,
    capture_stdout: bool,
) -> io::Result<Output> {
    let mut command = if lower_priority && Path::new("/usr/sbin/taskpolicy").exists() {
        let mut command = Command::new("/usr/sbin/taskpolicy");
        command.args(["-b", "git"]);
        command
    } else {
        Command::new("git")
    };
    if args.first() == Some(&"status") {
        command.arg("--no-optional-locks");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .arg("-C")
        .arg(cwd)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().map(drain);
    let stderr = drain(child.stderr.take().unwrap());
    let started = Instant::now();
    let mut delay = Duration::from_millis(1);
    loop {
        // Keep the leader waitable until inherited pipes close: a helper may
        // outlive git and still need its process group killed on the deadline.
        if stdout.as_ref().is_none_or(|r| r.is_finished()) && stderr.is_finished() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(Output {
                        status,
                        stdout: stdout
                            .map(|r| r.join().unwrap())
                            .transpose()?
                            .unwrap_or_default(),
                        stderr: stderr.join().unwrap()?,
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    kill_process_group(child.id());
                    let _ = child.wait();
                    return Err(error);
                }
            }
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            kill_process_group(child.id());
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        std::thread::sleep(delay.min(remaining));
        delay = (delay * 2).min(Duration::from_millis(20));
    }
}

fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes)?;
        Ok(bytes)
    })
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    // The child is the leader of a dedicated process group and is not reaped yet.
    unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
}

#[cfg(windows)]
fn kill_process_group(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
