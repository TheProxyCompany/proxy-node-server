//! Content fetching
//!
//! Handles fetching content from various sources: local files, base64, and URLs.

use std::fs;
use std::path::Path;

use super::storage::extract_extension;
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

    let extension = extract_extension(path).unwrap_or_else(|| "bin".to_string());
    let data = fs::read(source_path)?;

    Ok(FetchedContent {
        data,
        extension,
        source: path.to_string(),
        content_type: None,
    })
}

/// Fetch content from a URL
async fn fetch_from_url(url: &str) -> Result<FetchedContent, ContentError> {
    // Validate URL
    let parsed_url = reqwest::Url::parse(url)
        .map_err(|e| ContentError::InvalidUrl(format!("{}: {}", url, e)))?;

    // Build request with reasonable user agent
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

    // Check for success
    if !response.status().is_success() {
        return Err(ContentError::FetchFailed(format!(
            "HTTP {}: {}",
            response.status().as_u16(),
            response.status().canonical_reason().unwrap_or("Unknown")
        )));
    }

    // Get content type
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Get bytes
    let data = response
        .bytes()
        .await
        .map_err(|e| ContentError::FetchFailed(format!("Failed to read body: {}", e)))?
        .to_vec();

    // Determine extension from URL path or content-type
    let extension = extension_from_url(&parsed_url)
        .or_else(|| {
            content_type
                .as_ref()
                .and_then(|ct| extension_from_content_type(ct))
        })
        .unwrap_or_else(|| "bin".to_string());

    Ok(FetchedContent {
        data,
        extension,
        source: url.to_string(),
        content_type,
    })
}

/// Extract extension from URL path
fn extension_from_url(url: &reqwest::Url) -> Option<String> {
    url.path_segments()
        .and_then(|mut segments| segments.next_back())
        .and_then(extract_extension)
}

/// Map content-type to file extension
fn extension_from_content_type(content_type: &str) -> Option<String> {
    // Strip charset and other parameters
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();

    match mime {
        // Images
        "image/png" => Some("png".to_string()),
        "image/jpeg" => Some("jpg".to_string()),
        "image/gif" => Some("gif".to_string()),
        "image/webp" => Some("webp".to_string()),
        "image/svg+xml" => Some("svg".to_string()),
        "image/x-icon" | "image/vnd.microsoft.icon" => Some("ico".to_string()),

        // Documents
        "application/pdf" => Some("pdf".to_string()),
        "application/json" => Some("json".to_string()),
        "application/xml" | "text/xml" => Some("xml".to_string()),

        // Text
        "text/plain" => Some("txt".to_string()),
        "text/html" => Some("html".to_string()),
        "text/css" => Some("css".to_string()),
        "text/javascript" | "application/javascript" => Some("js".to_string()),
        "text/markdown" => Some("md".to_string()),

        // Audio
        "audio/mpeg" => Some("mp3".to_string()),
        "audio/wav" | "audio/x-wav" => Some("wav".to_string()),
        "audio/ogg" => Some("ogg".to_string()),
        "audio/webm" => Some("weba".to_string()),
        "audio/mp4" => Some("m4a".to_string()),

        // Video
        "video/mp4" => Some("mp4".to_string()),
        "video/webm" => Some("webm".to_string()),
        "video/ogg" => Some("ogv".to_string()),
        "video/quicktime" => Some("mov".to_string()),

        // Archives
        "application/zip" => Some("zip".to_string()),
        "application/gzip" => Some("gz".to_string()),
        "application/x-tar" => Some("tar".to_string()),

        _ => None,
    }
}
