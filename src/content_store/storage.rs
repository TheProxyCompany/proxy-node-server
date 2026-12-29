//! Content-addressed blob storage
//!
//! Stores files using SHA-256 hash as the filename, enabling deduplication
//! and content integrity verification. Content is stored at `~/Proxy/content/`
//! and referenced via `proxy://content/{hash}.{ext}` URIs.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ContentError, ContentRef};

static LOCAL_CONTENT_MISS_COUNT: AtomicU64 = AtomicU64::new(0);
static PEER_FETCH_MISS_COUNT: AtomicU64 = AtomicU64::new(0);
static PEER_FETCH_HIT_COUNT: AtomicU64 = AtomicU64::new(0);

pub use super::hash::{
    MAX_CONTENT_BLOB_BYTES, attachment_extension, compute_hash, extract_extension,
    normalized_extension, parse_content_ref,
};

/// Get the content directory path
pub fn content_dir(data_dir: &Path) -> Result<PathBuf, ContentError> {
    Ok(data_dir.join("content"))
}

/// Read a regular file with `O_NONBLOCK | O_NOFOLLOW` on Unix and a strict `1..=max_bytes`
/// bound, refusing symlinks, FIFOs, sockets, directories, device nodes, empty files, and
/// oversized files without blocking inside `open(2)`.
pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ContentError> {
    Ok(super::hash::read_regular_file_bounded(path, max_bytes)?)
}

pub fn store_bytes(
    data_dir: &Path,
    data: &[u8],
    extension: &str,
) -> Result<ContentRef, ContentError> {
    super::hash::store_bytes_in_dir(&content_dir(data_dir)?, data, extension).map_err(Into::into)
}

pub fn effective_attachment_extension(
    data: &[u8],
    filename: Option<&str>,
    mime_type: Option<&str>,
) -> String {
    attachment_extension(
        filename,
        crate::inference::types::sniff_media_type(data).or(mime_type),
    )
}

/// Store attachment bytes in content-addressed storage (enforcing `1..=20 MiB` and
/// sniffing magic bytes when metadata is absent) and return the SHA-256 hash.
pub fn store_attachment_bytes(
    data_dir: &Path,
    data: &[u8],
    filename: Option<&str>,
    mime_type: Option<&str>,
) -> Result<String, ContentError> {
    if let Some((bytes, extension, _)) = super::normalize_image(
        data,
        filename.unwrap_or_default(),
        mime_type.unwrap_or_default(),
    )
    .map_err(ContentError::TransformFailed)?
    {
        return Ok(store_bytes(data_dir, &bytes, extension)?.hash);
    }
    let extension = effective_attachment_extension(data, filename, mime_type);
    let stored = store_bytes(data_dir, data, &extension)?;
    Ok(stored.hash)
}

/// Build the content filename for an attachment from SHA and metadata.
pub fn attachment_reference(sha: &str, filename: Option<&str>, mime_type: Option<&str>) -> String {
    let extension = attachment_extension(filename, mime_type);
    format!("{}.{}", sha.trim().to_ascii_lowercase(), extension)
}

/// Get the filesystem path for a content reference (`proxy://content/abc.png` or `abc.png`).
pub fn get_path(data_dir: &Path, reference: &str) -> Result<PathBuf, ContentError> {
    let (sha, ext) = parse_content_ref(reference)
        .ok_or_else(|| ContentError::ContentNotFound(reference.into()))?;
    let path = content_dir(data_dir)?.join(format!("{sha}.{ext}"));
    match fs::symlink_metadata(&path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.file_type().is_file()
                && (1..=MAX_CONTENT_BLOB_BYTES as u64).contains(&meta.len()) =>
        {
            Ok(path)
        }
        Ok(_) => Err(ContentError::ContentNotFound(reference.into())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(ContentError::ContentNotFound(reference.into()))
        }
        Err(err) => Err(ContentError::Io(err)),
    }
}

/// Check if content exists locally.
pub fn exists(data_dir: &Path, reference: &str) -> Result<bool, ContentError> {
    match get_path(data_dir, reference) {
        Ok(_) => Ok(true),
        Err(ContentError::ContentNotFound(_)) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Read content bytes locally.
pub fn read(data_dir: &Path, reference: &str) -> Result<Vec<u8>, ContentError> {
    let path = match get_path(data_dir, reference) {
        Ok(path) => path,
        Err(ContentError::ContentNotFound(missing)) => {
            LOCAL_CONTENT_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
            return Err(ContentError::ContentNotFound(missing));
        }
        Err(err) => return Err(err),
    };
    match super::hash::read_regular_file_bounded(&path, MAX_CONTENT_BLOB_BYTES) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            LOCAL_CONTENT_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
            Err(ContentError::ContentNotFound(reference.into()))
        }
        Err(err) => {
            LOCAL_CONTENT_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
            Err(ContentError::Io(err))
        }
    }
}

/// Stream an HTTP response body into memory with a strict `1..=max_bytes` cap,
/// aborting immediately once cumulative chunks exceed `max_bytes` even when
/// `Content-Length` is omitted or chunk-encoded.
pub async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ContentError> {
    if let Some(content_len) = resp.content_length()
        && (content_len == 0 || content_len > max_bytes as u64)
    {
        return Err(ContentError::FetchFailed(format!(
            "response content-length {content_len} outside 1..={max_bytes}"
        )));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes))
        .unwrap_or(64 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ContentError::FetchFailed(format!("body chunk read failed: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ContentError::FetchFailed(format!(
                "response body exceeded {max_bytes}-byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    if buf.is_empty() {
        return Err(ContentError::FetchFailed(
            "response body is empty".to_string(),
        ));
    }
    Ok(buf)
}

pub async fn ensure_blob(
    data_dir: &Path,
    reference: &str,
    peers: &[String],
) -> Result<PathBuf, ContentError> {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex, Weak};
    type Gate = tokio::sync::Mutex<()>;
    static FLIGHTS: LazyLock<Mutex<HashMap<PathBuf, Weak<Gate>>>> = LazyLock::new(Mutex::default);
    let (sha, ext) = parse_content_ref(reference)
        .ok_or_else(|| ContentError::ContentNotFound(reference.into()))?;
    let reference = format!("{sha}.{ext}");
    let dir = content_dir(data_dir)?;
    let path = dir.join(&reference);
    if tokio::fs::symlink_metadata(&path).await.is_ok_and(|m| {
        !m.file_type().is_symlink()
            && m.file_type().is_file()
            && (1..=MAX_CONTENT_BLOB_BYTES as u64).contains(&m.len())
    }) {
        return Ok(path);
    }
    let gate = {
        let mut flights = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
        flights.retain(|_, weak| weak.strong_count() > 0);
        let weak = flights.entry(path.clone()).or_default();
        weak.upgrade().unwrap_or_else(|| {
            let gate = Arc::new(Gate::new(()));
            *weak = Arc::downgrade(&gate);
            gate
        })
    };
    let _guard = gate.lock().await;
    if tokio::fs::symlink_metadata(&path).await.is_ok_and(|m| {
        !m.file_type().is_symlink()
            && m.file_type().is_file()
            && (1..=MAX_CONTENT_BLOB_BYTES as u64).contains(&m.len())
    }) {
        return Ok(path);
    }
    LOCAL_CONTENT_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
    PEER_FETCH_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
    let client = super::fetch::shared_peer_client().map_err(ContentError::FetchFailed)?;
    super::fetch::fetch_blob(client, &dir, &reference, None, peers)
        .await
        .map_err(ContentError::FetchFailed)?;
    PEER_FETCH_HIT_COUNT.fetch_add(1, Ordering::Relaxed);
    Ok(path)
}

pub async fn read_or_fetch(
    data_dir: &Path,
    reference: &str,
    expected_sha: &str,
    peers: &[String],
) -> Result<Vec<u8>, ContentError> {
    if !parse_content_ref(reference).is_some_and(|(sha, _)| sha == expected_sha) {
        return Err(ContentError::ContentNotFound(reference.into()));
    }
    let path = ensure_blob(data_dir, reference, peers).await?;
    tokio::task::spawn_blocking(move || read_bounded_regular_file(&path, MAX_CONTENT_BLOB_BYTES))
        .await
        .map_err(|e| ContentError::Other(e.to_string()))?
}

/// Count of local content reads that returned ENOENT.
pub fn local_content_miss_count() -> u64 {
    LOCAL_CONTENT_MISS_COUNT.load(Ordering::Relaxed)
}

/// Counters for content peer-fetch instrumentation.
pub fn peer_fetch_counters() -> (u64, u64) {
    (
        PEER_FETCH_MISS_COUNT.load(Ordering::Relaxed),
        PEER_FETCH_HIT_COUNT.load(Ordering::Relaxed),
    )
}

/// Delete content
pub fn delete(data_dir: &Path, reference: &str) -> Result<(), ContentError> {
    let path = get_path(data_dir, reference)?;
    Ok(fs::remove_file(&path)?)
}

/// List all content in the store
pub fn list(data_dir: &Path) -> Result<Vec<String>, ContentError> {
    let dir = content_dir(data_dir)?;
    let entries: Vec<String> = fs::read_dir(&dir)?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()
                .map(|s| format!("proxy://content/{}", s))
        })
        .collect();
    Ok(entries)
}

/// Get content size in bytes
pub fn size(data_dir: &Path, reference: &str) -> Result<u64, ContentError> {
    let path = get_path(data_dir, reference)?;
    let metadata = fs::metadata(&path)?;
    Ok(metadata.len())
}
