//! Content fetching
//!
//! Handles fetching content from various sources: local files, URLs, and mesh peers.

use futures::StreamExt as _;
use sha2::Digest as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;

use super::storage::{
    MAX_CONTENT_BLOB_BYTES, attachment_extension, extract_extension, parse_content_ref,
    read_bounded_regular_file, read_bounded_response_bytes,
};
use super::types::{ContentError, ContentInput};

/// Fetched content ready for transformation
#[derive(Debug)]
pub struct FetchedContent {
    /// Raw bytes
    pub data: Vec<u8>,
    /// File extension (best guess from source)
    pub extension: String,
    /// Original source for provenance
    pub source: String,
    /// Content-Type from HTTP response (if URL fetch)
    pub content_type: Option<String>,
}

/// Fetch content from any supported input source
pub async fn fetch(input: ContentInput) -> Result<FetchedContent, ContentError> {
    match input {
        ContentInput::Path(path) => fetch_from_path(&path),
        ContentInput::Url(url) => fetch_from_url(&url).await,
    }
}

/// Fetch content from a local file path
fn fetch_from_path(path: &str) -> Result<FetchedContent, ContentError> {
    let source_path = Path::new(path);

    if !source_path.exists() {
        return Err(ContentError::FileNotFound(path.to_string()));
    }

    let data = read_bounded_regular_file(source_path, MAX_CONTENT_BLOB_BYTES)?;
    let extension =
        attachment_extension(Some(path), crate::inference::types::sniff_media_type(&data));

    Ok(FetchedContent {
        data,
        extension,
        source: path.to_string(),
        content_type: None,
    })
}

/// Fetch content from a URL
async fn fetch_from_url(url: &str) -> Result<FetchedContent, ContentError> {
    let parsed_url = reqwest::Url::parse(url)
        .map_err(|e| ContentError::InvalidUrl(format!("{}: {}", url, e)))?;

    let client = reqwest::Client::builder()
        .user_agent("Proxy/1.0 (Content Fetcher)")
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| ContentError::FetchFailed(format!("Failed to create client: {}", e)))?;

    let response = client
        .get(parsed_url.clone())
        .send()
        .await
        .map_err(|e| ContentError::FetchFailed(format!("Request failed: {}", e)))?;

    if !response.status().is_success() {
        return Err(ContentError::FetchFailed(format!(
            "HTTP {}: {}",
            response.status().as_u16(),
            response.status().canonical_reason().unwrap_or("Unknown")
        )));
    }

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let data = read_bounded_response_bytes(response, MAX_CONTENT_BLOB_BYTES).await?;

    let sniffed = crate::inference::types::sniff_media_type(&data);
    let url_filename = parsed_url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .filter(|s| !s.is_empty());
    let extension = if sniffed.is_some() {
        attachment_extension(url_filename, sniffed)
    } else {
        extension_from_url(&parsed_url)
            .or_else(|| {
                content_type
                    .as_ref()
                    .and_then(|ct| extension_from_content_type(ct))
            })
            .unwrap_or_else(|| attachment_extension(url_filename, content_type.as_deref()))
    };

    Ok(FetchedContent {
        data,
        extension,
        source: url.to_string(),
        content_type,
    })
}

fn extension_from_url(url: &reqwest::Url) -> Option<String> {
    url.path_segments()
        .and_then(|mut segments| segments.next_back())
        .and_then(extract_extension)
        .filter(|ext| super::hash::valid_extension(ext))
}

fn extension_from_content_type(content_type: &str) -> Option<String> {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();

    match mime {
        "image/png" => Some("png".to_string()),
        "image/jpeg" => Some("jpg".to_string()),
        "image/gif" => Some("gif".to_string()),
        "image/webp" => Some("webp".to_string()),
        "image/svg+xml" => Some("svg".to_string()),
        "image/x-icon" | "image/vnd.microsoft.icon" => Some("ico".to_string()),
        "application/pdf" => Some("pdf".to_string()),
        "application/json" => Some("json".to_string()),
        "application/xml" | "text/xml" => Some("xml".to_string()),
        "text/plain" => Some("txt".to_string()),
        "text/html" => Some("html".to_string()),
        "text/css" => Some("css".to_string()),
        "text/javascript" | "application/javascript" => Some("js".to_string()),
        "text/markdown" => Some("md".to_string()),
        "audio/mpeg" => Some("mp3".to_string()),
        "audio/wav" | "audio/x-wav" => Some("wav".to_string()),
        "audio/ogg" => Some("ogg".to_string()),
        "audio/webm" => Some("weba".to_string()),
        "audio/mp4" => Some("m4a".to_string()),
        "video/mp4" => Some("mp4".to_string()),
        "video/webm" => Some("webm".to_string()),
        "video/ogg" => Some("ogv".to_string()),
        "video/quicktime" => Some("mov".to_string()),
        "application/zip" => Some("zip".to_string()),
        "application/gzip" => Some("gz".to_string()),
        "application/x-tar" => Some("tar".to_string()),
        _ => None,
    }
}

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
pub const STALL_TIMEOUT: Duration = Duration::from_secs(30);

pub fn peer_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub fn shared_peer_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    match CLIENT.get_or_init(|| peer_client().map_err(|e| e.to_string())) {
        Ok(client) => Ok(client),
        Err(err) => Err(err.clone()),
    }
}

pub async fn fetch_blob(
    client: &reqwest::Client,
    content_dir: &Path,
    reference: &str,
    declared: Option<u64>,
    peers: &[String],
) -> Result<(u64, String), String> {
    let (sha, ext) = parse_content_ref(reference).ok_or("invalid content reference")?;
    let reference = format!("{sha}.{ext}");
    tokio::fs::create_dir_all(content_dir)
        .await
        .map_err(|e| e.to_string())?;
    let mut last_error = "no peers".to_string();
    for peer in peers {
        match fetch_from_peer(client, content_dir, &reference, declared, &sha, peer).await {
            Ok(bytes) => return Ok((bytes, peer.clone())),
            Err(reason) => {
                tracing::debug!(
                    target: "content",
                    %peer,
                    %reference,
                    %reason,
                    "mesh content: peer fetch failed; trying the next peer"
                );
                last_error = format!("{peer}: {reason}");
            }
        }
    }
    Err(last_error)
}

async fn fetch_from_peer(
    client: &reqwest::Client,
    content_dir: &Path,
    reference: &str,
    declared: Option<u64>,
    expected_sha: &str,
    peer: &str,
) -> Result<u64, String> {
    let url = format!("{}/v1/content/{reference}", peer.trim_end_matches('/'));
    let response = tokio::time::timeout(RESPONSE_TIMEOUT, client.get(&url).send())
        .await
        .map_err(|_| "no response headers before the stall timeout".to_string())?
        .map_err(|error| error.to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", response.status()));
    }
    let max = MAX_CONTENT_BLOB_BYTES as u64;
    let limit = declared.unwrap_or(max);
    if let (Some(length), Some(expected)) = (response.content_length(), declared)
        && length != expected
    {
        return Err(format!(
            "content-length {length} but the manifest says {expected}"
        ));
    }
    if limit > max || response.content_length().is_some_and(|n| n > limit) {
        return Err("content exceeds byte limit".into());
    }
    let mut part = PartFile::create(content_dir, reference).await?;
    let mut stream = response.bytes_stream();
    let mut hasher = sha2::Sha256::new();
    let mut received: u64 = 0;
    loop {
        let next = tokio::time::timeout(STALL_TIMEOUT, stream.next())
            .await
            .map_err(|_| format!("stalled after {received} bytes"))?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|error| format!("stream: {error}"))?;
        received += chunk.len() as u64;
        if received > limit {
            return Err("content exceeds byte limit".into());
        }
        hasher.update(&chunk);
        part.write(&chunk).await?;
    }
    if declared.is_some_and(|d| d != received) || (received == 0 && declared.is_none()) {
        return Err(format!("unexpected byte count: {received}"));
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha {
        tracing::warn!(
            target: "content",
            %peer,
            %reference,
            expected = %expected_sha,
            %actual,
            "mesh content: peer content mismatch; discarding"
        );
        return Err("sha256 mismatch".to_string());
    }
    part.commit(content_dir.join(reference)).await?;
    Ok(received)
}

struct PartFile {
    path: PathBuf,
    file: Option<tokio::fs::File>,
    committed: bool,
}

impl PartFile {
    async fn create(content_dir: &Path, reference: &str) -> Result<Self, String> {
        let path = content_dir.join(format!("{reference}.part-{}", uuid::Uuid::new_v4()));
        let file = tokio::fs::File::create_new(&path)
            .await
            .map_err(|error| format!("create {}: {error}", path.display()))?;
        Ok(Self {
            path,
            file: Some(file),
            committed: false,
        })
    }

    async fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        match self.file.as_mut() {
            Some(file) => file
                .write_all(chunk)
                .await
                .map_err(|error| format!("write {}: {error}", self.path.display())),
            None => Err("part file already closed".to_string()),
        }
    }

    async fn commit(mut self, target: PathBuf) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .await
                .map_err(|error| format!("flush {}: {error}", self.path.display()))?;
        }
        tokio::fs::rename(&self.path, &target)
            .await
            .map_err(|error| format!("rename into {}: {error}", target.display()))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
