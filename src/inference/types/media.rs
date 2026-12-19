#![allow(unused_imports)]
use super::*;

pub const OMITTED_VIDEO_NOTICE: &str =
    "[Attached video omitted: this model route does not support inline video input.]";

/// Parse a `data:[<mediatype>][;base64],<data>` URI into `(Option<media_type>, payload)`.
pub fn parse_data_uri(input: &str) -> Option<(Option<&str>, &str)> {
    let trimmed = input.trim();
    if !trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"))
    {
        return None;
    }
    let rest = &trimmed[5..];
    let (header, payload) = rest.split_once(',')?;
    let first_segment = header.split(';').next().unwrap_or("").trim();
    let media_type = if first_segment.is_empty() || first_segment.eq_ignore_ascii_case("base64") {
        None
    } else {
        Some(first_segment)
    };
    Some((media_type, payload))
}

/// Decode base64 that may include a `data:...;base64,` prefix, embedded whitespace/newlines,
/// URL-safe characters (`-`/`_`), or missing `=` padding.
pub fn decode_flexible_base64(input: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

    let payload = parse_data_uri(input).map(|(_, b64)| b64).unwrap_or(input);
    let cleaned: String = payload
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let unpadded = cleaned.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| STANDARD.decode(&cleaned))
        .ok()
}

/// Sniff standard image, video, and document MIME types from magic bytes.
pub fn sniff_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        return Some("image/tiff");
    }
    if (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"))
        && !std::str::from_utf8(bytes).is_ok_and(|text| !text.contains('\0'))
    {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Some("video/x-msvideo");
    }
    if bytes.starts_with(b"\x1A\x45\xDF\xA3") {
        return Some("video/webm");
    }
    if bytes.starts_with(b"%PDF") {
        return Some("application/pdf");
    }

    let ftyp_brand = if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        Some(&bytes[8..12])
    } else if bytes.len() >= 8 && &bytes[0..4] == b"ftyp" {
        Some(&bytes[4..usize::min(bytes.len(), 8)])
    } else {
        None
    };
    if let Some(brand) = ftyp_brand {
        if brand == b"qt  " || brand.starts_with(b"qt") {
            return Some("video/quicktime");
        }
        if brand.starts_with(b"heic")
            || brand.starts_with(b"heix")
            || brand.starts_with(b"hevc")
            || brand.starts_with(b"hevx")
        {
            return Some("image/heic");
        }
        if brand.starts_with(b"mif1") || brand.starts_with(b"msf1") {
            return Some("image/heif");
        }
        if brand.starts_with(b"mp4")
            || brand.starts_with(b"isom")
            || brand.starts_with(b"iso")
            || brand.starts_with(b"avc1")
            || brand.starts_with(b"M4V")
            || brand.starts_with(b"m4v")
            || brand.starts_with(b"mmp4")
            || brand.starts_with(b"dash")
        {
            return Some("video/mp4");
        }
    }

    None
}

/// Map macOS UTIs and common non-standard MIME aliases to standard MIME types.
pub fn map_uti_or_alias_to_mime(raw: &str) -> Option<&'static str> {
    let token = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    match token.as_str() {
        "public.png" => Some("image/png"),
        "public.jpeg" | "public.jpg" | "image/jpg" => Some("image/jpeg"),
        "public.gif" | "com.compuserve.gif" => Some("image/gif"),
        "public.tiff" | "public.tif" => Some("image/tiff"),
        "public.mp3" => Some("audio/mpeg"),
        "public.wav" | "com.microsoft.waveform-audio" => Some("audio/wav"),
        "public.mpeg-4-audio" | "com.apple.m4a-audio" => Some("audio/mp4"),
        "public.plain-text" | "public.utf8-plain-text" => Some("text/plain"),
        "public.json" => Some("application/json"),
        "public.webp" | "org.webmproject.webp" => Some("image/webp"),
        "public.svg-image" => Some("image/svg+xml"),
        "public.heic" => Some("image/heic"),
        "public.heif" => Some("image/heif"),
        "public.mpeg-4" | "public.mp4" => Some("video/mp4"),
        "com.apple.quicktime-movie" | "public.movie" => Some("video/quicktime"),
        "org.webmproject.webm" | "public.webm" => Some("video/webm"),
        "com.apple.m4v-video" | "public.m4v" | "video/m4v" => Some("video/x-m4v"),
        "public.mpeg" => Some("video/mpeg"),
        "public.avi" => Some("video/x-msvideo"),
        "com.adobe.pdf" | "public.pdf" => Some("application/pdf"),
        _ => None,
    }
}

/// Whether `media_type` is absent, generic (`application/octet-stream`), or a macOS UTI.
pub fn is_missing_or_generic_media_type(media_type: Option<&str>) -> bool {
    let Some(raw) = media_type else {
        return true;
    };
    let token = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    token.is_empty()
        || matches!(
            token.as_str(),
            "application/octet-stream"
                | "binary/octet-stream"
                | "application/x-empty"
                | "public.data"
                | "public.item"
                | "public.content"
        )
        || !token.contains('/')
}

/// Infer a MIME type from a file path or URL extension.
pub fn media_type_from_path_or_url(path_or_url: &str) -> Option<&'static str> {
    let clean = path_or_url.split(['?', '#']).next().unwrap_or(path_or_url);
    let last_segment = clean.rsplit('/').next().unwrap_or(clean);
    let (_, ext) = last_segment.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "heic" => Some("image/heic"),
        "heif" => Some("image/heif"),
        "tif" | "tiff" => Some("image/tiff"),
        "mp4" => Some("video/mp4"),
        "mov" | "qt" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        "m4v" => Some("video/x-m4v"),
        "mpeg" | "mpg" => Some("video/mpeg"),
        "avi" => Some("video/x-msvideo"),
        "pdf" => Some("application/pdf"),
        _ => None,
    }
}

/// Resolve a media type from optional declared MIME/UTI, optional filename/URL, and optional raw bytes.
pub fn resolve_media_type(
    media_type: Option<&str>,
    filename: Option<&str>,
    bytes: Option<&[u8]>,
) -> String {
    if !is_missing_or_generic_media_type(media_type) {
        let raw = media_type.unwrap_or_default();
        if let Some(mapped) = map_uti_or_alias_to_mime(raw) {
            return mapped.to_string();
        }
        return raw
            .split(';')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
    }

    if let Some(sniffed) = bytes.and_then(sniff_media_type) {
        return sniffed.to_string();
    }
    if let Some(mapped) = media_type.and_then(map_uti_or_alias_to_mime) {
        return mapped.to_string();
    }
    if let Some(from_name) = filename.and_then(media_type_from_path_or_url) {
        return from_name.to_string();
    }
    "image/png".to_string()
}

#[path = "request.rs"]
mod request;
pub use request::*;
