use rand_core::{OsRng, RngCore};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::TcpListener as StdTcpListener;
use std::num::TryFromIntError;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};

pub(super) fn instance_dir() -> Result<PathBuf, String> {
    let mut nonce = [0; 8];
    OsRng.fill_bytes(&mut nonce);
    Ok(super::install::application_dir()?
        .join("runtime/tunnel")
        .join(format!(
            "instance-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        )))
}

pub(super) fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_absolute() || dir.file_name().is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut path = PathBuf::new();
    for component in dir.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        path.push(component);
        let metadata = match path.symlink_metadata() {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                #[cfg(unix)]
                builder.mode(0o700);
                match builder.create(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
                path.symlink_metadata()?
            }
            result => result?,
        };
        let is_leaf = path == dir;
        let ok_dir = metadata.is_dir() || {
            #[cfg(unix)]
            {
                !is_leaf && is_trusted_os_symlink(&path, &metadata)
            }
            #[cfg(not(unix))]
            {
                let _ = is_leaf;
                false
            }
        };
        if !ok_dir {
            return Err(io::Error::other("Expected a directory without symlinks"));
        }
    }
    #[cfg(unix)]
    {
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        let metadata = dir_file.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        dir_file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn is_trusted_os_symlink(path: &Path, link_meta: &fs::Metadata) -> bool {
    if !link_meta.file_type().is_symlink() || link_meta.uid() != 0 {
        return false;
    }
    if unsafe { libc::geteuid() } == 0 {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent_meta) = parent.symlink_metadata() else {
        return false;
    };
    if !parent_meta.is_dir() || parent_meta.uid() != 0 || (parent_meta.mode() & 0o022) != 0 {
        return false;
    }
    let Ok(target_meta) = fs::metadata(path) else {
        return false;
    };
    target_meta.is_dir() && target_meta.uid() == 0 && (target_meta.mode() & 0o002) == 0
}

pub(super) fn sweep_stale_tokens(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with("cloudflared-")
            && name.ends_with(".token")
            && entry.file_type()?.is_file()
            && let Err(err) = fs::remove_file(entry.path())
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(err);
        }
    }
    Ok(())
}

struct TokenFileGuard(PathBuf);

impl TokenFileGuard {
    fn create(dir: &Path, token: &str) -> io::Result<Self> {
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let path = dir.join(format!("cloudflared-{}.token", hex::encode(nonce)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let mut file = options.open(&path)?;
        let guard = Self(path);
        file.write_all(token.trim().as_bytes())?;
        file.flush()?;
        Ok(guard)
    }
}

impl Drop for TokenFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) struct RunningCloudflared {
    pub child: Child,
    _token_file: TokenFileGuard,
}

impl RunningCloudflared {
    pub fn spawn(binary: &str, port: i32, dir: &Path, token: &str) -> io::Result<Self> {
        ensure_private_dir(dir)?;
        let token_file = TokenFileGuard::create(dir, token)?;
        let child = Command::new(binary)
            .args([
                "--protocol",
                "http2",
                "--metrics",
                &format!("127.0.0.1:{port}"),
                "--no-autoupdate",
                "tunnel",
                "run",
                "--token-file",
            ])
            .arg(&token_file.0)
            .env_remove("TUNNEL_TOKEN")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self {
            child,
            _token_file: token_file,
        })
    }
}

pub async fn reap_orphaned_cloudflared(binary_path: &str) {
    let Ok(output) = Command::new("ps")
        .args(["-axo", "pid=,ppid=,command="])
        .output()
        .await
    else {
        return;
    };
    let listing = String::from_utf8_lossy(&output.stdout).into_owned();
    for pid in orphaned_cloudflared_pids(&listing, binary_path) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
    }
}

pub fn orphaned_cloudflared_pids(listing: &str, binary_path: &str) -> Vec<i32> {
    listing
        .lines()
        .filter_map(|line| {
            let (pid, rest) = line.trim_start().split_once(char::is_whitespace)?;
            let (ppid, command) = rest.trim_start().split_once(char::is_whitespace)?;
            let pid: i32 = pid.parse().ok()?;
            let ppid: i32 = ppid.parse().ok()?;
            let command = command.trim_start();
            let runs_our_binary = command == binary_path
                || command
                    .strip_prefix(binary_path)
                    .is_some_and(|args| args.starts_with(' '));
            (ppid == 1 && runs_our_binary).then_some(pid)
        })
        .collect()
}

pub fn select_metrics_port(preferred_port: i32) -> Result<i32, String> {
    let preferred_port = u16::try_from(preferred_port).map_err(metrics_port_range_error)?;
    if preferred_port == 0 {
        return Err("Invalid cloudflared metrics port: port must be in 1...65535".to_string());
    }

    for offset in 0..=4_u16 {
        let Some(candidate_port) = preferred_port.checked_add(offset) else {
            break;
        };
        if let Ok(listener) = StdTcpListener::bind(("127.0.0.1", candidate_port)) {
            drop(listener);
            return Ok(i32::from(candidate_port));
        }
    }

    let listener = StdTcpListener::bind(("127.0.0.1", 0)).map_err(|err| {
        format!(
            "Failed to reserve cloudflared metrics port near {}: {}",
            preferred_port, err
        )
    })?;
    let fallback_port = listener
        .local_addr()
        .map_err(|err| {
            format!(
                "Failed to read fallback cloudflared metrics port near {}: {}",
                preferred_port, err
            )
        })?
        .port();
    drop(listener);
    Ok(i32::from(fallback_port))
}

fn metrics_port_range_error(err: TryFromIntError) -> String {
    format!("Invalid cloudflared metrics port: {}", err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener as StdTcpListener;

    #[test]
    fn select_metrics_port_skips_busy_preferred_port() {
        let listener = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let preferred_port = listener.local_addr().unwrap().port();
        let selected_port = select_metrics_port(i32::from(preferred_port)).unwrap();

        assert_ne!(selected_port, i32::from(preferred_port));
        assert!((1..=65_535).contains(&selected_port));
    }
}
