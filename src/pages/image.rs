//! The preview image behind a page's link card: PNG/JPEG detection and
//! dimension parsing, the transcode to the served `og.jpg`, and the
//! optional bundle icon.
//!
//! Every platform that unfurls a link fetches `og:image` with limits of its
//! own. WhatsApp documents a 600 KB ceiling and silently drops larger
//! images (drops are reported from about 300 KB), Bluesky re-encodes
//! anything over 1,000,000 bytes, and iMessage, Slack, Discord, Telegram
//! and Signal all pull the bytes down the device tunnel. So the served
//! preview is always a baseline JPEG of at most [`OG_IMAGE_MAX_BYTES`],
//! whatever the publisher handed over: a small enough JPEG is copied,
//! anything else (a PNG, an oversized JPEG, the rendered fallback card) is
//! transcoded with `sips` at descending qualities until it fits.

use std::path::Path;
use std::time::Duration;

use sha2::Digest as _;

use super::OG_IMAGE_FILE;

pub const OG_WIDTH: u32 = 1200;
pub const OG_HEIGHT: u32 = 630;
/// Hard byte ceiling on the served `og.jpg`. WhatsApp's documented limit is
/// 600 KB, community reports put real drops at about 300 KB, and Bluesky
/// re-encodes above 1,000,000; the smallest of those wins.
pub const OG_IMAGE_MAX_BYTES: u64 = 300_000;
/// Bundle-root file that, when it is a square PNG of at least
/// [`MIN_ICON_PX`], becomes the page's `<link rel="icon">`.
pub const ICON_FILE: &str = "icon.png";
/// Apple's touch icon is 180x180; anything smaller is not worth advertising.
pub const MIN_ICON_PX: u32 = 180;
/// How long any child process (Chrome, qlmanage, sips) may run.
pub(super) const OG_RENDER_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// JPEG qualities tried in order until the output fits under the ceiling.
const OG_JPEG_QUALITIES: &[u32] = &[82, 75, 68, 60, 52, 45];
const SIPS_BINARY: &str = "/usr/bin/sips";
const JPEG_SIGNATURE: [u8; 3] = [0xFF, 0xD8, 0xFF];
/// Where a transcode attempt lands before it is promoted to `og.jpg`. A
/// dotfile: the bundle copy skips those, so no asset can share the name.
const TRANSCODE_SCRATCH_FILE: &str = ".og-transcode.jpg";
/// Bytes read to learn an image's format and size. A JPEG's frame header
/// follows its metadata segments (EXIF, ICC profiles) and each of those is
/// at most 64 KB; anything that hides its frame past this is refused.
const HEADER_READ_LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
}

impl ImageFormat {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
        }
    }
}

/// Format and pixel size read from an image's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageInfo {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
}

/// The served preview image as the head tags and manifests describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OgImage {
    /// File name inside the bundle, always [`OG_IMAGE_FILE`].
    pub file: String,
    pub mime: &'static str,
    pub width: u32,
    pub height: u32,
    /// First eight hex characters of the file's SHA-256: the `?v=` query on
    /// its URL, so crawlers that cache an image by URL refetch after a
    /// republish.
    pub version: String,
}

/// A bundle icon the head advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconInfo {
    /// File name inside the bundle, always [`ICON_FILE`].
    pub file: String,
    /// Edge length in pixels (the icon is square).
    pub size: u32,
}

/// What the pipeline produced: the image, plus a warning when it could not
/// be brought under [`OG_IMAGE_MAX_BYTES`].
#[derive(Debug, Clone)]
pub struct PreparedOgImage {
    pub image: OgImage,
    pub warning: Option<String>,
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

/// Format by file signature: the 8-byte PNG signature or JPEG's `FF D8 FF`.
pub fn detect_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.starts_with(&PNG_SIGNATURE) {
        Some(ImageFormat::Png)
    } else if bytes.starts_with(&JPEG_SIGNATURE) {
        Some(ImageFormat::Jpeg)
    } else {
        None
    }
}

/// Width and height from a PNG's IHDR chunk, or `None` when the bytes are
/// not a PNG.
pub fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // Signature (8) + IHDR length (4) + "IHDR" (4) + width (4) + height (4).
    if bytes.len() < 24 || bytes[..8] != PNG_SIGNATURE || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    Some((width, height))
}

/// Width and height from a JPEG's first frame header (SOF0 baseline, SOF1
/// extended, SOF2 progressive), found by walking the marker segments after
/// SOI. Metadata segments (JFIF APP0, EXIF APP1, ICC APP2, tables) are
/// stepped over by their length. `None` when the bytes are not a JPEG, the
/// scan data starts before any frame header, or the frame is a kind
/// browsers do not render.
pub fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if !bytes.starts_with(&JPEG_SIGNATURE) {
        return None;
    }
    let mut index = 2;
    loop {
        if index + 4 > bytes.len() || bytes[index] != 0xFF {
            return None;
        }
        let marker = bytes[index + 1];
        match marker {
            // Fill bytes: a run of FF before the marker code.
            0xFF => index += 1,
            // Standalone markers carry no length: TEM, RSTn, SOI.
            0x01 | 0xD0..=0xD8 => index += 2,
            // Scan data or end of image before any frame header.
            0xD9 | 0xDA => return None,
            0xC0..=0xC2 => {
                // Length (2) + precision (1) + height (2) + width (2).
                if index + 9 > bytes.len() {
                    return None;
                }
                let height = u16::from_be_bytes([bytes[index + 5], bytes[index + 6]]);
                let width = u16::from_be_bytes([bytes[index + 7], bytes[index + 8]]);
                return Some((u32::from(width), u32::from(height)));
            }
            _ => {
                let length = usize::from(u16::from_be_bytes([bytes[index + 2], bytes[index + 3]]));
                if length < 2 {
                    return None;
                }
                index += 2 + length;
            }
        }
    }
}

/// Format and dimensions from an image's leading bytes.
pub fn image_info(bytes: &[u8]) -> Result<ImageInfo, String> {
    let format = detect_format(bytes).ok_or_else(|| "not a PNG or JPEG".to_string())?;
    let dimensions = match format {
        ImageFormat::Png => png_dimensions(bytes),
        ImageFormat::Jpeg => jpeg_dimensions(bytes),
    };
    let (width, height) =
        dimensions.ok_or_else(|| format!("could not read {} dimensions", format.label()))?;
    Ok(ImageInfo {
        format,
        width,
        height,
    })
}

/// Format and dimensions from the head of the file at `path`; at most
/// [`HEADER_READ_LIMIT`] bytes are loaded.
pub fn read_image_info(path: &Path) -> Result<ImageInfo, String> {
    use std::io::Read as _;
    let mut header = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(HEADER_READ_LIMIT).read_to_end(&mut header))
        .map_err(|error| error.to_string())?;
    image_info(&header)
}

/// Check that `path` is a PNG or JPEG of exactly 1200x630 from its header
/// alone; the body is never loaded. Errors carry the path.
pub fn verify_og_source(path: &Path) -> Result<ImageInfo, String> {
    let info = read_image_info(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if (info.width, info.height) != (OG_WIDTH, OG_HEIGHT) {
        return Err(format!(
            "{}: preview image is {}x{}, expected {OG_WIDTH}x{OG_HEIGHT}",
            path.display(),
            info.width,
            info.height
        ));
    }
    Ok(info)
}

// ---------------------------------------------------------------------------
// The served og.jpg
// ---------------------------------------------------------------------------

/// Produce `og.jpg` at `target` from `source`, a 1200x630 image the caller
/// has already verified. A JPEG that is already under the ceiling is copied
/// byte for byte; anything else is transcoded with `sips`. When no quality
/// fits (or `sips` is unavailable) the smallest result still ships, with a
/// warning. On error nothing is left at `target`, and no transcode scratch
/// beside it: on the rendered-fallback path a failure is only a warning,
/// and a stray dotfile in the bundle would be listed and served.
pub async fn prepare_og_image(
    source: &Path,
    info: ImageInfo,
    target: &Path,
) -> Result<PreparedOgImage, String> {
    let result = produce_og_jpeg(source, info, target).await;
    if result.is_err() {
        let _ = std::fs::remove_file(target);
        let _ = std::fs::remove_file(target.with_file_name(TRANSCODE_SCRATCH_FILE));
    }
    result
}

async fn produce_og_jpeg(
    source: &Path,
    info: ImageInfo,
    target: &Path,
) -> Result<PreparedOgImage, String> {
    let source_len = std::fs::metadata(source)
        .map_err(|error| format!("{}: {error}", source.display()))?
        .len();
    let warning = if info.format == ImageFormat::Jpeg && source_len <= OG_IMAGE_MAX_BYTES {
        std::fs::copy(source, target)
            .map_err(|error| format!("could not copy preview image: {error}"))?;
        None
    } else {
        transcode_to_jpeg(source, info.format, source_len, target).await?
    };
    let image = describe_og_image(target)?;
    Ok(PreparedOgImage { image, warning })
}

/// Transcode `source` to a JPEG at `target`, trying [`OG_JPEG_QUALITIES`]
/// in order and stopping at the first output under the ceiling. Each
/// attempt is kept only when it is smaller than the best so far, so the
/// file left at `target` is always the smallest one produced. An oversized
/// JPEG source seeds the race as its own candidate: when `sips` is missing
/// or only makes it bigger, the source itself ships. The scratch file is
/// gone on every exit, success or not.
async fn transcode_to_jpeg(
    source: &Path,
    format: ImageFormat,
    source_len: u64,
    target: &Path,
) -> Result<Option<String>, String> {
    let scratch = target.with_file_name(TRANSCODE_SCRATCH_FILE);
    let result = transcode_ladder(source, format, source_len, target, &scratch).await;
    let _ = std::fs::remove_file(&scratch);
    result
}

async fn transcode_ladder(
    source: &Path,
    format: ImageFormat,
    source_len: u64,
    target: &Path,
    scratch: &Path,
) -> Result<Option<String>, String> {
    let mut best: Option<u64> = None;
    if format == ImageFormat::Jpeg {
        std::fs::copy(source, target)
            .map_err(|error| format!("could not copy preview image: {error}"))?;
        best = Some(source_len);
    }
    let mut failure: Option<String> = None;
    if Path::new(SIPS_BINARY).is_file() {
        for &quality in OG_JPEG_QUALITIES {
            let attempt = sips_to_jpeg(source, scratch, quality).await;
            let len = match attempt.and_then(|()| {
                std::fs::metadata(scratch)
                    .map(|metadata| metadata.len())
                    .map_err(|error| format!("sips wrote no output: {error}"))
            }) {
                Ok(len) => len,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            };
            if best.is_none_or(|current| len < current) {
                std::fs::rename(scratch, target)
                    .map_err(|error| format!("could not place preview image: {error}"))?;
                best = Some(len);
            } else {
                let _ = std::fs::remove_file(scratch);
            }
            if len <= OG_IMAGE_MAX_BYTES {
                return Ok(None);
            }
        }
    } else {
        failure = Some(format!("{SIPS_BINARY} is not installed"));
    }
    match best {
        Some(len) => {
            let mut warning = oversize_warning(len);
            if let Some(failure) = failure {
                warning.push_str(&format!(" (sips: {failure})"));
            }
            Ok(Some(warning))
        }
        None => Err(format!(
            "could not transcode the preview image to JPEG: {}",
            failure.unwrap_or_else(|| "no output".to_string())
        )),
    }
}

fn oversize_warning(len: u64) -> String {
    format!(
        "preview image is {len} bytes; WhatsApp may drop images over {} KB",
        OG_IMAGE_MAX_BYTES / 1000
    )
}

/// `sips -s format jpeg -s formatOptions <quality> <source> --out <output>`:
/// a baseline sRGB JPEG at the source's pixel size.
async fn sips_to_jpeg(source: &Path, output: &Path, quality: u32) -> Result<(), String> {
    let _ = std::fs::remove_file(output);
    let mut sips = tokio::process::Command::new(SIPS_BINARY);
    sips.arg("-s")
        .arg("format")
        .arg("jpeg")
        .arg("-s")
        .arg("formatOptions")
        .arg(quality.to_string())
        .arg(source)
        .arg("--out")
        .arg(output)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    run_with_timeout(sips, "sips").await
}

/// Read the finished `og.jpg`, confirm it is a 1200x630 JPEG, and hash it
/// for its version.
fn describe_og_image(target: &Path) -> Result<OgImage, String> {
    let bytes = std::fs::read(target)
        .map_err(|error| format!("could not read the preview image: {error}"))?;
    let info = image_info(&bytes).map_err(|error| format!("preview image: {error}"))?;
    if info.format != ImageFormat::Jpeg {
        return Err(format!(
            "preview image came out as {}, expected JPEG",
            info.format.label()
        ));
    }
    if (info.width, info.height) != (OG_WIDTH, OG_HEIGHT) {
        return Err(format!(
            "preview image came out {}x{}, expected {OG_WIDTH}x{OG_HEIGHT}",
            info.width, info.height
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(&bytes));
    Ok(OgImage {
        file: OG_IMAGE_FILE.to_string(),
        mime: info.format.mime(),
        width: info.width,
        height: info.height,
        version: digest[..8].to_string(),
    })
}

// ---------------------------------------------------------------------------
// Bundle icon
// ---------------------------------------------------------------------------

/// The bundle's own `icon.png` at its root, when it is a square PNG of at
/// least [`MIN_ICON_PX`]. `Ok(None)` when there is no such file; `Err`
/// (a warning for the publisher) when there is one but it does not qualify.
/// The name must match byte for byte: the router serves `icon.png` only
/// when it is spelled exactly so on disk.
pub fn bundle_icon(dir: &Path) -> Result<Option<IconInfo>, String> {
    let present = std::fs::read_dir(dir)
        .map_err(|error| format!("{ICON_FILE} ignored: {error}"))?
        .flatten()
        .any(|entry| {
            entry.file_name() == ICON_FILE && entry.file_type().is_ok_and(|kind| kind.is_file())
        });
    if !present {
        return Ok(None);
    }
    let info = read_image_info(&dir.join(ICON_FILE))
        .map_err(|error| format!("{ICON_FILE} ignored: {error}"))?;
    if info.format != ImageFormat::Png {
        return Err(format!("{ICON_FILE} ignored: not a PNG"));
    }
    if info.width != info.height || info.width < MIN_ICON_PX {
        return Err(format!(
            "{ICON_FILE} ignored: {}x{}, expected a square of at least {MIN_ICON_PX} px",
            info.width, info.height
        ));
    }
    Ok(Some(IconInfo {
        file: ICON_FILE.to_string(),
        size: info.width,
    }))
}

// ---------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------

/// Run a tool to completion under [`OG_RENDER_TIMEOUT`].
pub(super) async fn run_with_timeout(
    mut command: tokio::process::Command,
    label: &str,
) -> Result<(), String> {
    let child = command
        .spawn()
        .map_err(|error| format!("{label} failed to start: {error}"))?;
    match tokio::time::timeout(OG_RENDER_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(output)) if output.status.success() => Ok(()),
        Ok(Ok(output)) => Err(format!("{label} exited with {}", output.status)),
        Ok(Err(error)) => Err(format!("{label} failed: {error}")),
        Err(_) => Err(format!(
            "{label} timed out after {}s",
            OG_RENDER_TIMEOUT.as_secs()
        )),
    }
}
