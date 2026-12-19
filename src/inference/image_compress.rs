//! In-memory downscaling and JPEG compression for oversized inference image payloads.
//!
//! Original files in `~/Proxy/content/` remain lossless and untouched on disk.
//! This module only compresses the transient inference copy so multi-screenshot
//! turns stay well below upstream gateway payload limits.

use std::borrow::Cow;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageReader, Limits, Rgb, RgbImage};
use serde_json::Value;

use super::types::{decode_flexible_base64, parse_data_uri, resolve_media_type};

/// Maximum long-edge dimension (in pixels) for inference image payloads.
pub const DEFAULT_MAX_LONG_EDGE: u32 = 2048;

/// Images at or below both `DEFAULT_MAX_LONG_EDGE` and this raw byte threshold pass through
/// untouched so small crisp screenshots, icons, and alpha PNGs stay lossless.
pub const COMPRESSION_TRIGGER_BYTES: usize = 512 * 1024;

/// Base64 length threshold matching `COMPRESSION_TRIGGER_BYTES` for fast-path checks.
pub const BASE64_COMPRESSION_TRIGGER_LEN: usize = (COMPRESSION_TRIGGER_BYTES * 4 / 3) + 4;

/// Default per-image raw byte budget (~1.5 MB raw, ~2.0 MB base64).
pub const DEFAULT_TARGET_MAX_IMAGE_BYTES: usize = 1_500_000;

/// Combined raw image byte budget across all images in a single request (~6 MiB raw, ~8 MiB base64).
pub const MAX_REQUEST_TOTAL_IMAGE_BYTES: usize = 6 * 1024 * 1024;

/// Combined base64 byte budget across all images in a single request (~8 MiB base64).
pub const MAX_REQUEST_TOTAL_IMAGE_BASE64_BYTES: usize = (MAX_REQUEST_TOTAL_IMAGE_BYTES * 4 / 3) + 4;

/// Minimum per-image raw byte budget when many images share a single request.
pub const MIN_PER_IMAGE_BUDGET_BYTES: usize = 256 * 1024;

const MAX_DECODED_IMAGE_DIMENSION: u32 = 16_384;
const MAX_DECODED_IMAGE_BYTES: u64 = 128 * 1024 * 1024;
const INITIAL_QUALITIES: &[u8] = &[85, 75, 65, 55];
const FALLBACK_EDGES: &[u32] = &[1536, 1280, 1024, 768];
const FALLBACK_QUALITIES: &[u8] = &[75, 60];

/// Result of preparing an image byte slice for outbound inference serialization.
pub struct PreparedInferenceImage<'a> {
    pub media_type: Cow<'a, str>,
    pub bytes: Cow<'a, [u8]>,
}

/// Compute a per-image raw byte budget for a request containing `image_count` images.
pub fn per_image_byte_budget(image_count: usize) -> usize {
    let count = image_count.max(1);
    (MAX_REQUEST_TOTAL_IMAGE_BYTES / count)
        .clamp(MIN_PER_IMAGE_BUDGET_BYTES, DEFAULT_TARGET_MAX_IMAGE_BYTES)
}

/// True when a normalized base64 image payload is large enough to inspect for compression.
pub fn base64_exceeds_compression_trigger(media_type: &str, base64_data: &str) -> bool {
    let mime = media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("image/")
        && mime != "image/svg+xml"
        && base64_data.len() > BASE64_COMPRESSION_TRIGGER_LEN
}

fn image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DECODED_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_DECODED_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_DECODED_IMAGE_BYTES);
    limits
}

fn flatten_to_rgb8(img: &DynamicImage) -> RgbImage {
    if !img.color().has_alpha() {
        return img.to_rgb8();
    }
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    let mut rgb = RgbImage::new(width, height);
    for (x, y, px) in rgba.enumerate_pixels() {
        let [r, g, b, a] = px.0;
        let alpha = u16::from(a);
        let inv = 255u16 - alpha;
        let out_r = ((u16::from(r) * alpha + 255 * inv + 127) / 255) as u8;
        let out_g = ((u16::from(g) * alpha + 255 * inv + 127) / 255) as u8;
        let out_b = ((u16::from(b) * alpha + 255 * inv + 127) / 255) as u8;
        rgb.put_pixel(x, y, Rgb([out_r, out_g, out_b]));
    }
    rgb
}

fn encode_jpeg(rgb: &RgbImage, quality: u8) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((rgb.as_raw().len() / 8).max(4096));
    let mut encoder = JpegEncoder::new_with_quality(&mut out, quality);
    encoder.encode_image(rgb).ok()?;
    Some(out)
}

fn record_candidate(best: &mut Option<Vec<u8>>, candidate: Vec<u8>, budget: usize) -> bool {
    let fits = candidate.len() <= budget;
    let is_smaller = best
        .as_ref()
        .is_none_or(|prev| candidate.len() < prev.len());
    if is_smaller {
        *best = Some(candidate);
    }
    fits
}

/// Downscale oversized images and transcode large images to JPEG in memory for inference.
///
/// Small images within `DEFAULT_MAX_LONG_EDGE` and `COMPRESSION_TRIGGER_BYTES` (and within
/// `target_max_bytes`), non-image payloads, SVGs, or undecodable inputs are returned untouched.
pub fn prepare_image_for_inference<'a>(
    bytes: &'a [u8],
    media_type: &'a str,
    target_max_bytes: usize,
) -> PreparedInferenceImage<'a> {
    let normalized_mime = media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase();
    if !normalized_mime.starts_with("image/") || normalized_mime == "image/svg+xml" {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    }

    let effective_budget = target_max_bytes.max(MIN_PER_IMAGE_BUDGET_BYTES);

    let Ok(header_reader) = ImageReader::new(Cursor::new(bytes)).with_guessed_format() else {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    };
    let Ok((width, height)) = header_reader.into_dimensions() else {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    };
    if width == 0
        || height == 0
        || width > MAX_DECODED_IMAGE_DIMENSION
        || height > MAX_DECODED_IMAGE_DIMENSION
    {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    }

    let long_edge = width.max(height);
    let pass_through_limit = COMPRESSION_TRIGGER_BYTES.min(effective_budget);
    if long_edge <= DEFAULT_MAX_LONG_EDGE && bytes.len() <= pass_through_limit {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    }

    let Ok(mut reader) = ImageReader::new(Cursor::new(bytes)).with_guessed_format() else {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    };
    reader.limits(image_limits());
    let Ok(decoded) = reader.decode() else {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed(media_type),
            bytes: Cow::Borrowed(bytes),
        };
    };

    let (dec_w, dec_h) = decoded.dimensions();
    let was_downscaled = dec_w > DEFAULT_MAX_LONG_EDGE || dec_h > DEFAULT_MAX_LONG_EDGE;
    let mut current = if was_downscaled {
        decoded.resize(
            DEFAULT_MAX_LONG_EDGE,
            DEFAULT_MAX_LONG_EDGE,
            FilterType::Triangle,
        )
    } else {
        decoded
    };

    let mut best_jpeg: Option<Vec<u8>> = None;

    let rgb = flatten_to_rgb8(&current);
    for &quality in INITIAL_QUALITIES {
        if let Some(encoded) = encode_jpeg(&rgb, quality)
            && record_candidate(&mut best_jpeg, encoded, effective_budget)
        {
            break;
        }
    }

    if best_jpeg
        .as_ref()
        .is_none_or(|buf| buf.len() > effective_budget)
    {
        for &edge in FALLBACK_EDGES {
            let (cur_w, cur_h) = current.dimensions();
            if cur_w.max(cur_h) > edge {
                current = current.resize(edge, edge, FilterType::Triangle);
            }
            let scaled_rgb = flatten_to_rgb8(&current);
            let mut satisfied = false;
            for &quality in FALLBACK_QUALITIES {
                if let Some(encoded) = encode_jpeg(&scaled_rgb, quality)
                    && record_candidate(&mut best_jpeg, encoded, effective_budget)
                {
                    satisfied = true;
                    break;
                }
            }
            if satisfied {
                break;
            }
        }
    }

    if let Some(jpeg) = best_jpeg
        && (was_downscaled || jpeg.len() < bytes.len())
    {
        return PreparedInferenceImage {
            media_type: Cow::Borrowed("image/jpeg"),
            bytes: Cow::Owned(jpeg),
        };
    }

    PreparedInferenceImage {
        media_type: Cow::Borrowed(media_type),
        bytes: Cow::Borrowed(bytes),
    }
}

fn count_data_images(value: &Value) -> usize {
    match value {
        Value::String(s) => {
            usize::from(s.starts_with("data:image/") && !s.starts_with("data:image/svg+xml"))
        }
        Value::Array(items) => items.iter().map(count_data_images).sum(),
        Value::Object(map) => map.values().map(count_data_images).sum(),
        _ => 0,
    }
}

fn compress_data_images_walk(value: &mut Value, budget: usize) {
    match value {
        Value::String(s) => {
            if !s.starts_with("data:image/") || s.starts_with("data:image/svg+xml") {
                return;
            }
            let Some((uri_mime, payload)) = parse_data_uri(s) else {
                return;
            };
            let mime_hint = uri_mime.unwrap_or("image/png");
            if payload.len() <= BASE64_COMPRESSION_TRIGGER_LEN
                && payload.len() <= (budget * 4 / 3) + 4
            {
                return;
            }
            let Some(decoded) = decode_flexible_base64(payload) else {
                return;
            };
            let resolved_mime = resolve_media_type(Some(mime_hint), None, Some(&decoded));
            let prepared = prepare_image_for_inference(&decoded, &resolved_mime, budget);
            if matches!(prepared.bytes, Cow::Owned(_)) {
                *s = format!(
                    "data:{};base64,{}",
                    prepared.media_type,
                    STANDARD.encode(prepared.bytes.as_ref())
                );
            }
        }
        Value::Array(items) => {
            for item in items {
                compress_data_images_walk(item, budget);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                compress_data_images_walk(val, budget);
            }
        }
        _ => {}
    }
}

/// Compress oversized `data:image/*;base64,...` strings in place across a raw JSON request body.
pub fn compress_oversized_data_images_in_json(value: &mut Value) {
    let image_count = count_data_images(value);
    if image_count == 0 {
        return;
    }
    let budget = per_image_byte_budget(image_count);
    compress_data_images_walk(value, budget);
}
