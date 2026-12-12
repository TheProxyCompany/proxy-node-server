use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, RwLock};

use super::{
    ImageSource, decode_flexible_base64, is_missing_or_generic_media_type,
    map_uti_or_alias_to_mime, resolve_media_type,
};

const CONTENT_IMAGE_CACHE_CAPACITY: usize = 64;
const CONTENT_IMAGE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

struct ContentImageCache {
    entries: VecDeque<(String, (String, Arc<String>))>,
    total_bytes: usize,
}

impl ContentImageCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(CONTENT_IMAGE_CACHE_CAPACITY),
            total_bytes: 0,
        }
    }
}

static CONTENT_DATA_DIR: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
static CONTENT_IMAGE_CACHE: OnceLock<Mutex<ContentImageCache>> = OnceLock::new();

type EncodeMedia = fn(&str, &[u8]) -> Result<(String, String), String>;
static MEDIA_ENCODER: OnceLock<EncodeMedia> = OnceLock::new();

pub fn register_content_data_dir(path: impl AsRef<Path>, encode: EncodeMedia) {
    MEDIA_ENCODER.get_or_init(|| encode);
    let slot = CONTENT_DATA_DIR.get_or_init(|| RwLock::new(None));
    *slot.write() = Some(path.as_ref().to_path_buf());
}

fn active_content_data_dir() -> Option<PathBuf> {
    if let Some(slot) = CONTENT_DATA_DIR.get()
        && let Some(dir) = slot.read().as_ref()
    {
        return Some(dir.clone());
    }
    std::env::var_os("PROXY_DATA_DIR")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("PROXY_DATA_ROOT").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join("Proxy")))
}

fn is_safe_content_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 160
        && !filename.starts_with('.')
        && !filename.contains("..")
        && filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn get_cached_content_image(filename: &str) -> Option<(String, Arc<String>)> {
    let cache = CONTENT_IMAGE_CACHE.get()?;
    let mut guard = cache.lock();
    let idx = guard.entries.iter().position(|(k, _)| k == filename)?;
    let entry = guard.entries.remove(idx)?;
    let value = entry.1.clone();
    guard.entries.push_back(entry);
    Some(value)
}

fn put_cached_content_image(filename: String, media_type: String, b64: Arc<String>) {
    let cache = CONTENT_IMAGE_CACHE.get_or_init(|| Mutex::new(ContentImageCache::new()));
    let mut guard = cache.lock();
    if let Some(idx) = guard.entries.iter().position(|(k, _)| k == &filename)
        && let Some((_, (_, old))) = guard.entries.remove(idx)
    {
        guard.total_bytes = guard.total_bytes.saturating_sub(old.len());
    }
    let val_len = b64.len();
    if val_len > CONTENT_IMAGE_CACHE_MAX_BYTES {
        return;
    }
    while guard.entries.len() >= CONTENT_IMAGE_CACHE_CAPACITY
        || guard.total_bytes.saturating_add(val_len) > CONTENT_IMAGE_CACHE_MAX_BYTES
    {
        let Some((_, (_, evicted))) = guard.entries.pop_front() else {
            break;
        };
        guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
    }
    guard.total_bytes = guard.total_bytes.saturating_add(val_len);
    guard.entries.push_back((filename, (media_type, b64)));
}

pub fn warm_content_image_cache(filename: &str, media_type: &str, base64_data: &str) {
    if !is_safe_content_filename(filename) || base64_data.is_empty() {
        return;
    }
    if get_cached_content_image(filename).is_none()
        && let Some(bytes) = decode_flexible_base64(base64_data)
    {
        let _ = encode_content_image(filename, media_type, &bytes);
    }
}

pub fn encode_content_image(
    filename: &str,
    media_type: &str,
    bytes: &[u8],
) -> Result<(String, Arc<String>), String> {
    let key = filename
        .strip_prefix("proxy://content/")
        .unwrap_or(filename);
    if let Some(hit) = get_cached_content_image(key) {
        return Ok(hit);
    }
    let encode = MEDIA_ENCODER
        .get()
        .ok_or("content image wire encoder is not registered")?;
    let (mime, data) = encode(media_type, bytes)?;
    let encoded = Arc::new(data);
    put_cached_content_image(key.to_owned(), mime.clone(), encoded.clone());
    Ok((mime, encoded))
}

pub(super) fn resolve_proxy_content_url(url: &str) -> Option<ImageSource> {
    try_resolve_proxy_content_url(url).ok().flatten()
}

pub(crate) fn unresolved_internal_media_error(url: &str) -> String {
    let trimmed = url.trim();
    match try_resolve_proxy_content_url(trimmed) {
        Err(detail) => format!("Unresolved internal content reference `{trimmed}`: {detail}"),
        Ok(_) => format!(
            "Unresolved internal content reference `{trimmed}`: backing file is missing or unreadable in the active Proxy content directory"
        ),
    }
}

fn try_resolve_proxy_content_url(url: &str) -> Result<Option<ImageSource>, String> {
    let Some(filename) = url.strip_prefix("proxy://content/") else {
        return Ok(None);
    };
    if !is_safe_content_filename(filename) {
        return Err("invalid internal content filename".into());
    }
    if let Some((media_type, b64)) = get_cached_content_image(filename) {
        return Ok(Some(ImageSource::Base64 {
            media_type,
            data: (*b64).clone(),
        }));
    }
    let Some(data_dir) = active_content_data_dir() else {
        return Ok(None);
    };
    let Ok(bytes) = std::fs::read(data_dir.join("content").join(filename)) else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Err("backing file is empty in the active Proxy content directory".into());
    }
    let media_type = resolve_media_type(None, Some(filename), Some(&bytes));
    let (media_type, encoded) = encode_content_image(filename, &media_type, &bytes)?;
    Ok(Some(ImageSource::Base64 {
        media_type,
        data: (*encoded).clone(),
    }))
}

fn std_b64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(super) fn is_canonical_standard_base64(data: &str) -> bool {
    let bytes = data.as_bytes();
    if bytes.len() < 4 || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let head_end = bytes.len() - 2;
    if !bytes[..head_end]
        .iter()
        .all(|&b| std_b64_sextet(b).is_some())
    {
        return false;
    }
    match (bytes[head_end], bytes[head_end + 1]) {
        (b'=', b'=') => std_b64_sextet(bytes[head_end - 1]).is_some_and(|v| (v & 0b1111) == 0),
        (b2, b'=') => std_b64_sextet(b2).is_some_and(|v| (v & 0b11) == 0),
        (b2, b3) => std_b64_sextet(b2).is_some() && std_b64_sextet(b3).is_some(),
    }
}

pub(super) fn is_normalized_base64(media_type: &str, data: &str) -> bool {
    !is_missing_or_generic_media_type(Some(media_type))
        && map_uti_or_alias_to_mime(media_type).is_none()
        && !media_type.contains(';')
        && media_type == media_type.trim()
        && !media_type.bytes().any(|b| b.is_ascii_uppercase())
        && is_canonical_standard_base64(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stub_encode(media_type: &str, bytes: &[u8]) -> Result<(String, String), String> {
        if bytes.starts_with(b"corrupt") {
            return Err("HEIF wire decoding failed: corrupt container".into());
        }
        Ok((media_type.to_owned(), "AQIDBA==".into()))
    }

    #[test]
    fn unresolved_media_error_distinguishes_decode_failure_from_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let content_dir = dir.path().join("content");
        std::fs::create_dir_all(&content_dir).unwrap();
        std::fs::write(content_dir.join("broken.heic"), b"corrupt-heic-bytes").unwrap();
        std::fs::write(content_dir.join("empty.heic"), b"").unwrap();
        register_content_data_dir(dir.path(), stub_encode);

        let decode_err = unresolved_internal_media_error("proxy://content/broken.heic");
        assert!(decode_err.contains("HEIF wire decoding failed: corrupt container"));
        assert!(!decode_err.contains("missing or unreadable"));

        let empty_err = unresolved_internal_media_error("proxy://content/empty.heic");
        assert!(empty_err.contains("backing file is empty"));

        let missing_err = unresolved_internal_media_error("proxy://content/absent.heic");
        assert!(missing_err.contains("backing file is missing or unreadable"));
    }
}
