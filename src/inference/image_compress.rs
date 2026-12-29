//! Prepare only the transient inference copy. The budget never depends on later turns.
// Keep the encoder aligned with proxy-harness/src/content_image_compress.rs.
use std::borrow::Cow;
use std::io::Cursor;

use super::types::{decode_flexible_base64, parse_data_uri, resolve_media_type};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use image::codecs::{gif::GifDecoder, jpeg::JpegEncoder, webp::WebPDecoder};
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{
    AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, Rgb, RgbImage,
};
use serde_json::Value;

pub const DEFAULT_MAX_LONG_EDGE: u32 = 1536;
pub const DEFAULT_TARGET_MAX_IMAGE_BYTES: usize = 500_000;
const LOSSLESS_PASSTHROUGH_MAX_BYTES: usize = 96_000;
const MAX_DECODED_IMAGE_DIMENSION: u32 = 16_384;
const MAX_DECODED_IMAGE_BYTES: u64 = 128 * 1024 * 1024;
/// Result of preparing an image byte slice for outbound inference serialization.
pub struct PreparedInferenceImage<'a> {
    pub media_type: Cow<'a, str>,
    pub bytes: Cow<'a, [u8]>,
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

fn animated(bytes: &[u8], format: ImageFormat) -> image::ImageResult<bool> {
    match format {
        ImageFormat::Gif => {
            let mut gif = GifDecoder::new(Cursor::new(bytes))?;
            gif.set_limits(image_limits())?;
            Ok(gif.into_frames().nth(1).is_some())
        }
        ImageFormat::WebP => Ok(WebPDecoder::new(Cursor::new(bytes))?.has_animation()),
        ImageFormat::Png => {
            image::codecs::png::PngDecoder::with_limits(Cursor::new(bytes), image_limits())?
                .is_apng()
        }
        _ => Ok(false),
    }
}

pub fn prepare_image_for_inference<'a>(
    bytes: &'a [u8],
    media_type: &'a str,
) -> PreparedInferenceImage<'a> {
    let original = PreparedInferenceImage {
        media_type: Cow::Borrowed(media_type),
        bytes: Cow::Borrowed(bytes),
    };
    if !media_type.starts_with("image/") || media_type.starts_with("image/svg+xml") {
        return original;
    }
    let Ok(mut reader) = ImageReader::new(Cursor::new(bytes)).with_guessed_format() else {
        return original;
    };
    let Some(format) = reader.format() else {
        return original;
    };
    reader.limits(image_limits());
    let Ok(mut decoder) = reader.into_decoder() else {
        return original;
    };
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let (w, h) = decoder.dimensions();
    let passthrough_bytes = match format {
        ImageFormat::Jpeg | ImageFormat::WebP => DEFAULT_TARGET_MAX_IMAGE_BYTES,
        _ => LOSSLESS_PASSTHROUGH_MAX_BYTES,
    };
    if orientation == Orientation::NoTransforms
        && w.max(h) <= DEFAULT_MAX_LONG_EDGE
        && bytes.len() <= passthrough_bytes
    {
        return original;
    }
    if w.min(h) == 0 || decoder.total_bytes() > MAX_DECODED_IMAGE_BYTES {
        return original;
    }
    if animated(bytes, format).unwrap_or(false) {
        if bytes.len() <= DEFAULT_TARGET_MAX_IMAGE_BYTES {
            return original;
        }
        eprintln!("Animation exceeds the inference image limit. Sending a still preview only.");
    }
    let must_transform = orientation != Orientation::NoTransforms
        || w.max(h) > DEFAULT_MAX_LONG_EDGE
        || bytes.len() > DEFAULT_TARGET_MAX_IMAGE_BYTES;
    let Ok(mut image) = DynamicImage::from_decoder(decoder) else {
        return original;
    };
    image.apply_orientation(orientation);
    if image.width().max(image.height()) > DEFAULT_MAX_LONG_EDGE {
        image = image.resize(
            DEFAULT_MAX_LONG_EDGE,
            DEFAULT_MAX_LONG_EDGE,
            FilterType::CatmullRom,
        );
    }
    for edge in [DEFAULT_MAX_LONG_EDGE, 1280, 1024, 768, 512] {
        if edge != DEFAULT_MAX_LONG_EDGE {
            if image.width().max(image.height()) <= edge {
                continue;
            }
            image = image.resize(edge, edge, FilterType::CatmullRom);
        }
        let rgb = flatten_to_rgb8(&image);
        for quality in [82, 74, 65, 55] {
            if let Some(jpeg) =
                encode_jpeg(&rgb, quality).filter(|buf| buf.len() <= DEFAULT_TARGET_MAX_IMAGE_BYTES)
            {
                if !must_transform && jpeg.len() >= bytes.len() {
                    return original;
                }
                return PreparedInferenceImage {
                    media_type: Cow::Borrowed("image/jpeg"),
                    bytes: Cow::Owned(jpeg),
                };
            }
        }
    }
    original
}

pub(super) const OMITTED_IMAGE: &str =
    "[Older inline image omitted to stay within 18 MiB request image limit]";

#[derive(Default)]
pub(super) struct ImageBudget(usize);

impl ImageBudget {
    // Visit newest first. Never change the encoding to fit a later attachment.
    pub(super) fn retain(&mut self, bytes: usize) -> bool {
        let newest = self.0 == 0;
        self.0 = self.0.saturating_add(bytes);
        newest || self.0 <= 18 * 1024 * 1024
    }
}

pub fn compress_oversized_data_images_in_json(value: &mut Value) {
    normalize_parts(value, &mut ImageBudget::default());
}

fn normalize_parts(value: &mut Value, budget: &mut ImageBudget) {
    match value {
        Value::Array(items) => {
            for item in items.iter_mut().rev() {
                normalize_parts(item, budget);
            }
        }
        Value::Object(map) => {
            let input = map.get("type").is_some_and(|kind| kind == "input_image");
            let image = input
                || matches!(
                    map.get("type").and_then(Value::as_str),
                    Some("image_url" | "image")
                );
            if image {
                let key = if map.contains_key("image_url") {
                    "image_url"
                } else {
                    "url"
                };
                if let Some(field) = map.get_mut(key) {
                    let url = match field {
                        Value::Object(fields) => fields.get_mut("url"),
                        other => Some(other),
                    };
                    if let Some(Value::String(uri)) = url
                        && uri.starts_with("data:image/")
                    {
                        normalize_uri(uri);
                        if !budget.retain(
                            uri.split_once(',')
                                .map_or(uri.len(), |(_, data)| data.len()),
                        ) {
                            *value = serde_json::json!({"type": if input {"input_text"} else {"text"}, "text": OMITTED_IMAGE});
                        }
                    }
                }
            } else {
                for child in map.values_mut().rev() {
                    normalize_parts(child, budget);
                }
            }
        }
        _ => {}
    }
}

fn normalize_uri(uri: &mut String) {
    let Some((mime, payload)) = parse_data_uri(uri) else {
        return;
    };
    let Some(decoded) = decode_flexible_base64(payload) else {
        return;
    };
    let resolved = resolve_media_type(mime, None, Some(&decoded));
    let prepared = prepare_image_for_inference(&decoded, &resolved);
    if let Cow::Owned(bytes) = prepared.bytes {
        *uri = format!(
            "data:{};base64,{}",
            prepared.media_type,
            STANDARD.encode(bytes)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::RgbaImage;

    #[test]
    fn screenshot_png_data_uri_compresses_to_1536_jpeg() {
        let mut img = RgbaImage::new(2560, 1440);
        for (x, y, px) in img.enumerate_pixels_mut() {
            let v = ((x.wrapping_mul(17) ^ y.wrapping_mul(31)).wrapping_add((x + y) / 3)) as u8;
            px.0 = [v / 2, (x / 5) as u8, (y / 5) as u8, 255];
        }
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut out, ImageFormat::Png)
            .unwrap();
        let png = out.into_inner();
        let mut payload = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "image_url",
                    "image_url": { "url": format!("data:image/png;base64,{}", STANDARD.encode(&png)) }
                }]
            }]
        });
        compress_oversized_data_images_in_json(&mut payload);
        let url = payload["messages"][0]["content"][0]["image_url"]["url"]
            .as_str()
            .unwrap();
        assert!(url.starts_with("data:image/jpeg;base64,"));
        let (_, b64) = url.split_once(',').unwrap();
        let jpeg = STANDARD.decode(b64).unwrap();
        assert!(jpeg.len() <= DEFAULT_TARGET_MAX_IMAGE_BYTES);
        let decoded = image::load_from_memory(&jpeg).unwrap();
        assert_eq!(decoded.width(), DEFAULT_MAX_LONG_EDGE);
    }
}
