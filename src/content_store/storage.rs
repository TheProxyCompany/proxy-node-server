//! Content-addressed blob storage
//!
//! Stores files using SHA-256 hash as the filename, enabling deduplication
//! and content integrity verification. Content is stored at ~/Proxy/content/
//! and referenced via `proxy://content/{hash}.{ext}` URIs.
//!
//! ## Storage Format
//!
//! Files are stored as: `~/Proxy/content/{sha256_hash}.{extension}`
//!
//! Example: `~/Proxy/content/a1b2c3d4...f8.png`
//!
//! ## References
//!
//! Content is referenced using proxy:// URIs:
//! - `proxy://content/a1b2c3d4...f8.png`

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ContentError, ContentRef};

static LOCAL_CONTENT_MISS_COUNT: AtomicU64 = AtomicU64::new(0);
static PEER_FETCH_MISS_COUNT: AtomicU64 = AtomicU64::new(0);
static PEER_FETCH_HIT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Get the content directory path
pub fn content_dir(data_dir: &Path) -> Result<PathBuf, ContentError> {
    Ok(data_dir.join("content"))
}

pub use super::hash::{attachment_extension, compute_hash, extract_extension};

pub fn store_bytes(
    data_dir: &Path,
    data: &[u8],
    extension: &str,
) -> Result<ContentRef, ContentError> {
    super::hash::store_bytes_in_dir(&content_dir(data_dir)?, data, extension).map_err(Into::into)
}

/// Store attachment bytes in content-addressed storage and return the SHA-256 hash.
pub fn store_attachment_bytes(
    data_dir: &Path,
    data: &[u8],
    filename: Option<&str>,
    mime_type: Option<&str>,
) -> Result<String, ContentError> {
    let extension = attachment_extension(filename, mime_type);
    let stored = store_bytes(data_dir, data, &extension)?;
    Ok(stored.hash)
}

/// Build the content filename for an attachment from SHA and metadata.
pub fn attachment_reference(sha: &str, filename: Option<&str>, mime_type: Option<&str>) -> String {
    let extension = attachment_extension(filename, mime_type);
    format!("{}.{}", sha, extension)
}

fn content_filename(reference: &str) -> Result<&str, ContentError> {
    let name = reference
        .strip_prefix("proxy://content/")
        .unwrap_or(reference);
    if name.contains(['/', '\\', '\0'])
        || Path::new(name).file_name().and_then(|v| v.to_str()) != Some(name)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid content filename",
        )
        .into());
    }
    Ok(name)
}

/// Get the filesystem path for a content reference
///
/// Accepts either:
/// - Full URI: `proxy://content/abc123.png`
/// - Just the filename: `abc123.png`
pub fn get_path(data_dir: &Path, reference: &str) -> Result<PathBuf, ContentError> {
    let filename = content_filename(reference)?;

    let path = content_dir(data_dir)?.join(filename);

    if !path.try_exists()? {
        return Err(ContentError::ContentNotFound(reference.to_string()));
    }

    Ok(path)
}

/// Check if content exists
///
/// Accepts either full URI or filename.
pub fn exists(data_dir: &Path, reference: &str) -> Result<bool, ContentError> {
    let filename = content_filename(reference)?;

    let path = content_dir(data_dir)?.join(filename);
    Ok(path.try_exists()?)
}

struct LocalContentRead {
    filename: String,
    path: PathBuf,
    bytes: Option<Vec<u8>>,
}

fn read_local_validated(
    data_dir: &Path,
    reference: &str,
) -> Result<LocalContentRead, ContentError> {
    let filename = content_filename(reference)?.to_string();
    let path = content_dir(data_dir)?.join(&filename);
    let bytes = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            LOCAL_CONTENT_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(err) => return Err(ContentError::Io(err)),
    };
    Ok(LocalContentRead {
        filename,
        path,
        bytes,
    })
}

/// Read content bytes
///
/// Accepts either full URI or filename.
pub fn read(data_dir: &Path, reference: &str) -> Result<Vec<u8>, ContentError> {
    read_local_validated(data_dir, reference)?
        .bytes
        .ok_or_else(|| ContentError::ContentNotFound(reference.to_string()))
}

/// Read content bytes, fetching from a mesh peer on local miss.
///
/// Tries local filesystem first. On ENOENT, iterates `peer_base_urls` and
/// fetches `/v1/content/{reference}`. The returned bytes are SHA-256-verified
/// against `expected_sha` before being stored locally for future reads.
///
/// Only used by the attachment path -- `content::read` stays pure-local so hot
/// paths never block on network.
pub async fn read_or_fetch(
    data_dir: &Path,
    reference: &str,
    expected_sha: &str,
    peer_base_urls: &[String],
) -> Result<Vec<u8>, ContentError> {
    let LocalContentRead {
        filename,
        path,
        bytes,
    } = read_local_validated(data_dir, reference)?;
    if let Some(bytes) = bytes {
        return Ok(bytes);
    }

    PEER_FETCH_MISS_COUNT.fetch_add(1, Ordering::Relaxed);

    if peer_base_urls.is_empty() {
        tracing::warn!(reference, "content miss with no peers available");
        return Err(ContentError::ContentNotFound(reference.to_string()));
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| ContentError::FetchFailed(format!("HTTP client: {e}")))?;
    let fetch_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

    for base_url in peer_base_urls {
        if std::time::Instant::now() >= fetch_deadline {
            tracing::warn!(reference, "peer content fetch budget exhausted");
            break;
        }
        let url = format!("{base_url}/v1/content/{filename}");
        let resp = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                tracing::debug!(peer = %base_url, status = %r.status(), "peer content fetch non-200");
                continue;
            }
            Err(e) => {
                tracing::debug!(peer = %base_url, error = %e, "peer content fetch failed");
                continue;
            }
        };

        let bytes = match resp.bytes().await {
            Ok(b) => b.to_vec(),
            Err(e) => {
                tracing::debug!(peer = %base_url, error = %e, "peer content body read failed");
                continue;
            }
        };

        let actual_sha = compute_hash(&bytes);
        if actual_sha != expected_sha {
            tracing::warn!(
                peer = %base_url,
                expected = %expected_sha,
                actual = %actual_sha,
                "peer content SHA mismatch -- discarding"
            );
            continue;
        }

        super::hash::atomic_write_blob(&path, &bytes)?;

        PEER_FETCH_HIT_COUNT.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            peer = %base_url,
            reference,
            bytes = bytes.len(),
            "fetched missing content from peer"
        );
        return Ok(bytes);
    }

    Err(ContentError::ContentNotFound(reference.to_string()))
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
///
/// Removes the content file. Use with caution - this breaks any references to it.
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
