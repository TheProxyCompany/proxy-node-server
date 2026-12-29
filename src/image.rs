//! Normalize HEIF at ingest, before content addressing. Replication stays byte exact.
#[cfg(target_os = "macos")]
#[path = "content_store/imageio_macos.rs"]
mod imageio;

const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;

pub type NormalizedImage = (Vec<u8>, &'static str, &'static str);

pub fn normalize_image(
    data: &[u8],
    filename: &str,
    mime_type: &str,
) -> Result<Option<NormalizedImage>, String> {
    normalize_image_bounded(data, filename, mime_type, MAX_IMAGE_BYTES)
}

pub fn normalize_image_bounded(
    data: &[u8],
    filename: &str,
    mime_type: &str,
    max_bytes: usize,
) -> Result<Option<NormalizedImage>, String> {
    #[cfg(target_os = "macos")]
    if imageio::is_heif(data, filename, mime_type) {
        return imageio::encode(data, max_bytes.min(MAX_IMAGE_BYTES)).map(Some);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (data, filename, mime_type, max_bytes);
    Ok(None)
}
