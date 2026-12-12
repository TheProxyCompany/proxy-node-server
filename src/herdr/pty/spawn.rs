//! Native Unix PTY spawner for hosted CLI harnesses.
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::fd;

pub struct SpawnedPty {
    pub master_fd: OwnedFd,
    pub child: Child,
}

pub fn foreground_process_group_id_for_tty_fd(fd: RawFd) -> Option<u32> {
    let pgid = unsafe { libc::tcgetpgrp(fd) };
    (pgid > 0).then_some(pgid as u32)
}

pub fn spawn_pty_process(
    rows: u16,
    cols: u16,
    program: &Path,
    args: &[String],
    cwd: &Path,
    env: &BTreeMap<String, String>,
) -> io::Result<SpawnedPty> {
    use std::os::unix::process::CommandExt;

    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    let mut winsize = libc::winsize {
        ws_row: rows.max(24),
        ws_col: cols.max(80),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe {
        libc::openpty(
            &mut master_raw,
            &mut slave_raw,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut winsize,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };
    fd::set_cloexec(master_raw)?;
    fd::set_cloexec(slave_raw)?;

    let stdin_fd = fd::duplicate_cloexec_fd(slave_raw)?;
    let stdout_fd = fd::duplicate_cloexec_fd(slave_raw)?;
    let stderr_fd = fd::duplicate_cloexec_fd(slave_raw)?;
    drop(slave_fd);

    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .envs(env)
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .stdin(unsafe { Stdio::from_raw_fd(stdin_fd) })
        .stdout(unsafe { Stdio::from_raw_fd(stdout_fd) })
        .stderr(unsafe { Stdio::from_raw_fd(stderr_fd) });

    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let _ = CString::new(program.to_string_lossy().as_bytes());
    let child = command.spawn()?;
    Ok(SpawnedPty { master_fd, child })
}
