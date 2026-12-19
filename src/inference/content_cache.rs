use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use parking_lot::{Mutex, RwLock};

use super::image_compress::{
    DEFAULT_TARGET_MAX_IMAGE_BYTES, base64_exceeds_compression_trigger, prepare_image_for_inference,
};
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

pub fn register_content_data_dir(path: impl AsRef<Path>) {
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
    let resolved_mime = resolve_media_type(Some(media_type), Some(filename), None);
    let (final_mime, canonical) = if is_canonical_standard_base64(base64_data)
        && !base64_exceeds_compression_trigger(&resolved_mime, base64_data)
    {
        (resolved_mime, base64_data.to_string())
    } else if let Some(decoded) = decode_flexible_base64(base64_data) {
        let sniffed = resolve_media_type(Some(media_type), Some(filename), Some(&decoded));
        let prepared =
            prepare_image_for_inference(&decoded, &sniffed, DEFAULT_TARGET_MAX_IMAGE_BYTES);
        (
            prepared.media_type.into_owned(),
            STANDARD.encode(prepared.bytes.as_ref()),
        )
    } else {
        return;
    };
    put_cached_content_image(filename.to_string(), final_mime, Arc::new(canonical));
}

pub(super) fn resolve_proxy_content_url(url: &str) -> Option<ImageSource> {
    let filename = url.strip_prefix("proxy://content/")?;
    if !is_safe_content_filename(filename) {
        return None;
    }
    if let Some((media_type, b64)) = get_cached_content_image(filename) {
        return Some(ImageSource::Base64 {
            media_type,
            data: (*b64).clone(),
        });
    }
    let data_dir = active_content_data_dir()?;
    let bytes = std::fs::read(data_dir.join("content").join(filename)).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let raw_media_type = resolve_media_type(None, Some(filename), Some(&bytes));
    let prepared =
        prepare_image_for_inference(&bytes, &raw_media_type, DEFAULT_TARGET_MAX_IMAGE_BYTES);
    let media_type = prepared.media_type.into_owned();
    let encoded = STANDARD.encode(prepared.bytes.as_ref());
    put_cached_content_image(
        filename.to_string(),
        media_type.clone(),
        Arc::new(encoded.clone()),
    );
    Some(ImageSource::Base64 {
        media_type,
        data: encoded,
    })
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
