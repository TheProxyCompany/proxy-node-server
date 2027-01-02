use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use super::types::ContentRef;

pub const MAX_CONTENT_BLOB_BYTES: usize = 20 * 1024 * 1024;

pub fn valid_extension(ext: &str) -> bool {
    (1..=16).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn normalized_extension(ext: &str) -> io::Result<String> {
    valid_extension(ext)
        .then(|| ext.to_ascii_lowercase())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid content extension"))
}

pub fn parse_content_ref(reference: &str) -> Option<(String, String)> {
    let (sha, ext) = reference
        .strip_prefix("proxy://content/")
        .unwrap_or(reference)
        .split_once('.')?;
    (sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && valid_extension(ext))
    .then(|| (sha.to_owned(), ext.to_ascii_lowercase()))
}

pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_regular_file_in_range(path, 1, max_bytes)
}

pub(crate) fn read_regular_file_in_range(
    path: &Path,
    min_bytes: usize,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let max = max_bytes.min(MAX_CONTENT_BLOB_BYTES) as u64;
    let allowed = min_bytes as u64..=max;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || !allowed.contains(&meta.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file within the size limits",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut bytes)?;
    if !allowed.contains(&(bytes.len() as u64)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "content size outside limit",
        ));
    }
    Ok(bytes)
}

pub fn compute_hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

pub fn extract_extension(filename: &str) -> Option<String> {
    Path::new(filename)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_lowercase())
}

pub(super) fn atomic_write_blob(target: &Path, data: &[u8]) -> io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut file = fs::File::create_new(&tmp)?;
    let result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&tmp, target));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn store_bytes_in_dir(
    content_dir: &Path,
    data: &[u8],
    extension: &str,
) -> io::Result<ContentRef> {
    if data.is_empty() || data.len() > MAX_CONTENT_BLOB_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "content size outside 1..=20 MiB",
        ));
    }
    let extension = normalized_extension(extension)?;
    let hash = compute_hash(data);
    let filename = format!("{hash}.{extension}");
    fs::create_dir_all(content_dir)?;
    let content_path = content_dir.join(&filename);
    let present = fs::symlink_metadata(&content_path)
        .map(|m| m.is_file() && m.len() == data.len() as u64)
        .unwrap_or(false);
    if !present {
        atomic_write_blob(&content_path, data)?;
    }
    Ok(ContentRef {
        hash,
        extension,
        uri: format!("proxy://content/{filename}"),
        path: content_path,
        size: data.len() as u64,
    })
}

/// Resolve the storage extension for a message attachment.
pub fn attachment_extension(filename: Option<&str>, mime_type: Option<&str>) -> String {
    if let Some(normalized) =
        mime_type.map(|m| m.split(';').next().unwrap_or(m).trim().to_ascii_lowercase())
        && matches!(
            normalized.as_str(),
            "image/png"
                | "image/jpeg"
                | "image/gif"
                | "image/webp"
                | "image/heic"
                | "image/heif"
                | "video/mp4"
                | "video/quicktime"
                | "video/webm"
                | "video/x-msvideo"
                | "application/pdf"
        )
    {
        return mime_extension(&normalized);
    }
    if let Some(extension) = filename
        .and_then(extract_extension)
        .filter(|ext| valid_extension(ext))
    {
        return extension;
    }

    mime_type
        .map(mime_extension)
        .unwrap_or_else(|| "bin".to_string())
}

fn mime_extension(mime_type: &str) -> String {
    let normalized = mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase();

    match normalized.as_str() {
        "image/png" => "png".to_string(),
        "image/jpeg" => "jpg".to_string(),
        "image/gif" => "gif".to_string(),
        "image/webp" => "webp".to_string(),
        "image/svg+xml" => "svg".to_string(),
        "video/x-msvideo" => "avi".to_string(),
        "video/quicktime" => "mov".to_string(),
        "application/octet-stream" => "bin".to_string(),
        "application/pdf" => "pdf".to_string(),
        "application/json" => "json".to_string(),
        "text/plain" => "txt".to_string(),
        "text/markdown" => "md".to_string(),
        _ => default_mime_extension(&normalized),
    }
}

fn default_mime_extension(token: &str) -> String {
    let Some(subtype) = token.split('/').nth(1) else {
        return "bin".to_string();
    };
    let normalized = subtype.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return "bin".to_string();
    }
    if normalized == "jpeg" {
        return "jpg".to_string();
    }
    if normalized == "svg+xml" {
        return "svg".to_string();
    }

    normalized
        .split('+')
        .next()
        .filter(|value| valid_extension(value))
        .unwrap_or("bin")
        .to_string()
}
