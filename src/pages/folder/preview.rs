//! Preview-image resolution and transcoding for folder-backed pages.

use std::path::Path;

use sha2::Digest as _;

use super::super::OG_IMAGE_FILE;
use super::super::image::{
    ImageFormat, OG_HEIGHT, OG_IMAGE_MAX_BYTES, OG_WIDTH, OgImage, prepare_og_image,
};
use super::super::publish::{OgSource, PageRecord, check_og_source, render_og_image};

/// The author's `og.png`, transcoded to the served `og.jpg` when present.
pub(super) const OG_PNG_FILE: &str = "og.png";
/// Transient files this module writes into the folder while it works. All
/// dotfiles: never served, never listed, never replicated.
const OG_RENDER_FILE: &str = ".og-render.png";
const OG_SOURCE_SCRATCH: &str = ".og-source.jpg";

/// Put the served `og.jpg` in place and say where it came from.
///
/// The author's `og.png` is transcoded to `og.jpg` when it is the newer
/// of the two (or the only one); an `og.jpg` that verifies is used as is
/// (transcoded in place when it is over the size ceiling), unless it was
/// rendered from a title that has since changed; otherwise a card is
/// rendered from the title. Pinning sets both files to the publish time,
/// so a later edit of either is the newer one next time. A preview that
/// cannot be produced costs the card, not the publish.
pub(super) async fn prepare_preview(
    dir: &Path,
    title: &str,
    username: &str,
    slug: &str,
    previous: Option<&PageRecord>,
    warnings: &mut Vec<String>,
) -> (Option<OgImage>, OgSource) {
    let og_png = dir.join(OG_PNG_FILE);
    let og_jpg = dir.join(OG_IMAGE_FILE);
    let png_newer = og_png.is_file()
        && match (mtime(&og_png), mtime(&og_jpg)) {
            (Some(png), Some(jpg)) => png > jpg,
            (Some(_), None) => true,
            _ => false,
        };
    if png_newer && let Some(image) = transcode_png(&og_png, &og_jpg, warnings).await {
        return (Some(image), OgSource::Bundle);
    }
    if og_jpg.is_file() {
        let rendered_before = previous.is_some_and(|record| record.og_source == OgSource::Rendered);
        let title_changed = previous.is_none_or(|record| record.title != title);
        if !(rendered_before && title_changed) {
            let source = if rendered_before {
                OgSource::Rendered
            } else {
                OgSource::Bundle
            };
            match check_og_source(&og_jpg) {
                Ok(info) => {
                    let len = std::fs::metadata(&og_jpg).map(|m| m.len()).unwrap_or(0);
                    if info.format == ImageFormat::Jpeg && len <= OG_IMAGE_MAX_BYTES {
                        match og_image_of(&og_jpg) {
                            Ok(image) => return (Some(image), source),
                            Err(warning) => warnings.push(warning),
                        }
                    } else {
                        let scratch = dir.join(OG_SOURCE_SCRATCH);
                        let result = match std::fs::copy(&og_jpg, &scratch) {
                            Ok(_) => prepare_og_image(&scratch, info, &og_jpg).await,
                            Err(error) => Err(format!("could not stage {OG_IMAGE_FILE}: {error}")),
                        };
                        let _ = std::fs::remove_file(&scratch);
                        match result {
                            Ok(prepared) => {
                                warnings.extend(prepared.warning);
                                return (Some(prepared.image), source);
                            }
                            Err(warning) => warnings.push(format!("{OG_IMAGE_FILE}: {warning}")),
                        }
                    }
                }
                Err(error) => {
                    warnings.push(format!("{OG_IMAGE_FILE} ignored: {error}"));
                    if og_png.is_file()
                        && let Some(image) = transcode_png(&og_png, &og_jpg, warnings).await
                    {
                        return (Some(image), OgSource::Bundle);
                    }
                    return (None, OgSource::Bundle);
                }
            }
        }
    } else if og_png.is_file()
        && let Some(image) = transcode_png(&og_png, &og_jpg, warnings).await
    {
        return (Some(image), OgSource::Bundle);
    }
    let rendered = dir.join(OG_RENDER_FILE);
    let result = match render_og_image(title, username, slug, &rendered).await {
        Ok(info) => prepare_og_image(&rendered, info, &og_jpg).await,
        Err(error) => Err(error),
    };
    let _ = std::fs::remove_file(&rendered);
    match result {
        Ok(prepared) => {
            warnings.extend(prepared.warning);
            (Some(prepared.image), OgSource::Rendered)
        }
        Err(warning) => {
            warnings.push(warning);
            (None, OgSource::Bundle)
        }
    }
}

/// `og.png` -> `og.jpg`. A problem is a warning, and `None`.
async fn transcode_png(
    og_png: &Path,
    og_jpg: &Path,
    warnings: &mut Vec<String>,
) -> Option<OgImage> {
    match check_og_source(og_png) {
        Ok(info) => match prepare_og_image(og_png, info, og_jpg).await {
            Ok(prepared) => {
                warnings.extend(prepared.warning);
                Some(prepared.image)
            }
            Err(warning) => {
                warnings.push(format!("{OG_PNG_FILE}: {warning}"));
                None
            }
        },
        Err(error) => {
            warnings.push(format!("{OG_PNG_FILE} ignored: {error}"));
            None
        }
    }
}

pub(super) fn mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The served preview as it sits in the folder: always `og.jpg`, always
/// 1200x630 (verified by the caller), versioned by its sha256.
fn og_image_of(path: &Path) -> Result<OgImage, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{OG_IMAGE_FILE}: {error}"))?;
    let sha = hex::encode(sha2::Sha256::digest(&bytes));
    Ok(OgImage {
        file: OG_IMAGE_FILE.to_string(),
        mime: "image/jpeg",
        width: OG_WIDTH,
        height: OG_HEIGHT,
        version: sha[..8].to_string(),
    })
}
