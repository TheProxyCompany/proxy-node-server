//! Multimodal image and video source normalization for unified inference messages.

use serde::{Deserialize, Serialize};

use super::media::{
    decode_flexible_base64, is_missing_or_generic_media_type, map_uti_or_alias_to_mime,
    media_type_from_path_or_url, parse_data_uri, resolve_media_type,
};
use crate::inference::content_cache::{is_normalized_base64, resolve_proxy_content_url};
pub use crate::inference::content_cache::{register_content_data_dir, warm_content_image_cache};
use crate::inference::image_compress::{
    DEFAULT_TARGET_MAX_IMAGE_BYTES, base64_exceeds_compression_trigger, prepare_image_for_inference,
};

/// Image source for multimodal content.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImageSource {
    /// Base64-encoded image data
    Base64 { media_type: String, data: String },
    /// URL reference with optional caller-declared MIME type
    Url {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
}

impl ImageSource {
    /// Parse a `data:<mime>;base64,<data>` URI or `proxy://content/<sha>` URI into
    /// normalized `ImageSource::Base64`, or a regular URI into `ImageSource::Url`.
    pub fn from_url_or_data_uri(url: &str) -> Self {
        Self::from_url_with_media_type(url, None)
    }

    /// Parse a URI with an optional caller-declared MIME type (such as Gemini `fileData.mimeType`).
    pub fn from_url_with_media_type(url: &str, declared_media_type: Option<&str>) -> Self {
        let trimmed = url.trim();
        let normalized_declared = declared_media_type.and_then(|raw| {
            let trimmed_mime = raw.trim();
            if is_missing_or_generic_media_type(Some(trimmed_mime)) {
                map_uti_or_alias_to_mime(trimmed_mime).map(str::to_string)
            } else {
                Some(resolve_media_type(Some(trimmed_mime), None, None))
            }
        });
        if let Some((uri_media_type, payload)) = parse_data_uri(trimmed) {
            let mime = uri_media_type
                .or(normalized_declared.as_deref())
                .unwrap_or_default();
            Self::normalized_base64(mime, payload)
        } else if let Some(resolved) = resolve_proxy_content_url(trimmed) {
            resolved
        } else {
            Self::Url {
                url: trimmed.to_string(),
                media_type: normalized_declared,
            }
        }
    }

    /// Normalize a base64 payload (stripping optional `data:...;base64,` prefix,
    /// whitespace/newlines, and URL-safe/unpadded alphabet), resolve its MIME type
    /// via magic-byte sniffing when missing, generic, or a macOS UTI, and downscale
    /// or JPEG-compress oversized images in memory before inference.
    pub fn normalized_base64(media_type: &str, data: &str) -> Self {
        if is_normalized_base64(media_type, data)
            && !base64_exceeds_compression_trigger(media_type, data)
        {
            return Self::Base64 {
                media_type: media_type.to_string(),
                data: data.to_string(),
            };
        }
        let (effective_media_type, payload) = match parse_data_uri(data) {
            Some((uri_mime, inner_payload)) => {
                let chosen = if is_missing_or_generic_media_type(Some(media_type)) {
                    uri_mime.unwrap_or(media_type)
                } else {
                    media_type
                };
                (chosen, inner_payload)
            }
            None => (media_type, data),
        };

        if let Some(decoded) = decode_flexible_base64(payload) {
            use base64::Engine as _;
            use base64::engine::general_purpose::STANDARD;
            let resolved_media_type =
                resolve_media_type(Some(effective_media_type), None, Some(&decoded));
            let prepared = prepare_image_for_inference(
                &decoded,
                &resolved_media_type,
                DEFAULT_TARGET_MAX_IMAGE_BYTES,
            );
            Self::Base64 {
                media_type: prepared.media_type.into_owned(),
                data: STANDARD.encode(prepared.bytes.as_ref()),
            }
        } else {
            let resolved_media_type = resolve_media_type(Some(effective_media_type), None, None);
            let clean_data: String = payload
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            Self::Base64 {
                media_type: resolved_media_type,
                data: clean_data,
            }
        }
    }

    /// Re-compress an inline base64 image in place if it exceeds `target_max_bytes`.
    pub fn compress_to_budget(&mut self, target_max_bytes: usize) {
        let Self::Base64 { media_type, data } = self else {
            return;
        };
        if !media_type.starts_with("image/") || media_type == "image/svg+xml" {
            return;
        }
        let b64_budget = (target_max_bytes * 4 / 3) + 4;
        if data.len() <= b64_budget {
            return;
        }
        let Some(decoded) = decode_flexible_base64(data) else {
            return;
        };
        let prepared = prepare_image_for_inference(&decoded, media_type, target_max_bytes);
        if let std::borrow::Cow::Owned(new_bytes) = prepared.bytes {
            use base64::Engine as _;
            use base64::engine::general_purpose::STANDARD;
            let new_media_type = prepared.media_type.into_owned();
            *media_type = new_media_type;
            *data = STANDARD.encode(&new_bytes);
        }
    }

    /// Normalize `ImageSource` before dispatching to captioning or a provider adapter.
    pub fn into_normalized(self) -> Self {
        match self {
            Self::Url { url, media_type } => {
                Self::from_url_with_media_type(&url, media_type.as_deref())
            }
            Self::Base64 {
                ref media_type,
                ref data,
            } if is_normalized_base64(media_type, data)
                && !base64_exceeds_compression_trigger(media_type, data) =>
            {
                self
            }
            Self::Base64 { media_type, data } => Self::normalized_base64(&media_type, &data),
        }
    }

    /// Serialize as a `data:<media_type>;base64,<data>` URI or return the URL as-is.
    pub fn to_url_string(&self) -> String {
        match self {
            Self::Base64 { media_type, data } => format!("data:{media_type};base64,{data}"),
            Self::Url { url, .. } => url.clone(),
        }
    }

    /// True when this inline or URL media source carries video rather than a still image.
    pub fn is_video(&self) -> bool {
        fn mime_is_video(raw: &str) -> bool {
            if let Some(mapped) = map_uti_or_alias_to_mime(raw) {
                return mapped.starts_with("video/");
            }
            raw.trim()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("video/"))
        }

        match self {
            Self::Base64 { media_type, .. } => mime_is_video(media_type),
            Self::Url { url, media_type } => {
                if let Some(declared) = media_type.as_deref().filter(|s| !s.trim().is_empty()) {
                    mime_is_video(declared)
                } else if let Some((Some(uri_mime), _)) = parse_data_uri(url) {
                    mime_is_video(uri_mime)
                } else {
                    media_type_from_path_or_url(url).is_some_and(|mime| mime.starts_with("video/"))
                }
            }
        }
    }
}
