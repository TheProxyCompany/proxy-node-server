use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const MAX_BYTES: u64 = 256;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid device key file")
}

fn canonical_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path.parent().ok_or_else(invalid)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(parent
        .canonicalize()?
        .join(path.file_name().ok_or_else(invalid)?))
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

fn validate(file: &File, _path: &Path) -> io::Result<u64> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(invalid());
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err(invalid());
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
        let mut path = [0u8; libc::PATH_MAX as usize];
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if CStr::from_bytes_until_nul(&path)
            .map_err(|_| invalid())?
            .to_bytes()
            != _path.as_os_str().as_bytes()
        {
            return Err(invalid());
        }
    }
    Ok(metadata.len())
}

pub(super) fn read_at_canonical_path(path: &Path) -> io::Result<String> {
    let file = options().read(true).open(path)?;
    let length = validate(&file, path)?;
    let mut value = String::new();
    if length == 0 || file.take(MAX_BYTES + 1).read_to_string(&mut value)? as u64 != length {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) fn read_regular_key_file(path: &Path) -> io::Result<String> {
    read_at_canonical_path(&canonical_path(path)?)
}

pub(super) fn write_key_file(path: &Path, value: &str) -> io::Result<()> {
    if value.is_empty() || value.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let path = canonical_path(path)?;
    let mut file = match options().write(true).create_new(true).open(&path) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            options().write(true).open(&path)?
        }
        result => result?,
    };
    validate(&file, &path)?;
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.set_len(0)?;
    file.write_all(value.as_bytes())
}
