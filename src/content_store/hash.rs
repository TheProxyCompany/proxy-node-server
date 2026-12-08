use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::Path;

use super::types::ContentRef;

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

pub(super) fn atomic_write_blob(target: &Path, data: &[u8]) -> std::io::Result<()> {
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
) -> std::io::Result<ContentRef> {
    if extension.is_empty() || extension.contains(['/', '\\', '\0']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid content extension",
        ));
    }
    let hash = compute_hash(data);
    let filename = format!("{hash}.{extension}");
    fs::create_dir_all(content_dir)?;
    let content_path = content_dir.join(&filename);
    let present = fs::metadata(&content_path)
        .map(|m| m.is_file() && m.len() == data.len() as u64)
        .unwrap_or(false);
    if !present {
        atomic_write_blob(&content_path, data)?;
    }
    Ok(ContentRef {
        hash,
        extension: extension.to_string(),
        uri: format!("proxy://content/{filename}"),
        path: content_path,
        size: data.len() as u64,
    })
}

pub fn attachment_extension(filename: Option<&str>, mime_type: Option<&str>) -> String {
    if let Some(ext) = filename.and_then(extract_extension) {
        return ext;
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
        "application/pdf" => "pdf".to_string(),
        "application/json" => "json".to_string(),
        "text/plain" => "txt".to_string(),
        "text/markdown" => "md".to_string(),
        _ => {
            let Some(sub) = normalized.split('/').nth(1) else {
                return "bin".to_string();
            };
            let sub = sub.trim();
            if sub.is_empty() {
                "bin".to_string()
            } else if sub == "jpeg" {
                "jpg".to_string()
            } else if sub == "svg+xml" {
                "svg".to_string()
            } else {
                sub.split('+')
                    .next()
                    .filter(|v| !v.is_empty())
                    .unwrap_or("bin")
                    .to_string()
            }
        }
    }
}
