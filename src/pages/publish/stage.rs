#![allow(unused_imports)]
use super::*;

/// proxy.ing usernames: lowercase alphanumerics and hyphens, like slugs.
pub(crate) fn is_valid_username(username: &str) -> bool {
    is_valid_slug(username)
}

/// Copy the source into `staging`. Symlinks are refused, dotfiles skipped,
/// component names must be servable, and the size caps apply.
pub(crate) fn stage_source(request: &PublishRequest, staging: &Path) -> Result<(), SqliteError> {
    std::fs::create_dir_all(staging)?;
    let mut total: u64 = 0;
    match (&request.source_dir, &request.source_html) {
        (Some(dir), _) => copy_tree(dir, staging, "", &mut total),
        (None, Some(file)) => copy_file(file, &staging.join(INDEX_FILE), INDEX_FILE, &mut total),
        (None, None) => Err(invalid("source_dir or source_html is required")),
    }
}

pub(crate) fn copy_tree(
    source: &Path,
    destination: &Path,
    relative: &str,
    total: &mut u64,
) -> Result<(), SqliteError> {
    let mut entries: Vec<_> = std::fs::read_dir(source)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(invalid(format!(
                "{}: file name is not valid UTF-8",
                entry.path().display()
            )));
        };
        if name.starts_with('.') {
            continue;
        }
        let relative_path = if relative.is_empty() {
            name.to_string()
        } else {
            format!("{relative}/{name}")
        };
        if !is_valid_path_component(name) {
            return Err(invalid(format!(
                "{relative_path}: file names may only use letters, digits, '.', '_' and '-'"
            )));
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(invalid(format!(
                "{relative_path}: symlinks are not allowed in a page bundle"
            )));
        }
        let target = destination.join(name);
        if file_type.is_dir() {
            std::fs::create_dir_all(&target)?;
            copy_tree(&entry.path(), &target, &relative_path, total)?;
        } else if file_type.is_file() {
            copy_file(&entry.path(), &target, &relative_path, total)?;
        }
    }
    Ok(())
}

pub(crate) fn copy_file(
    source: &Path,
    target: &Path,
    relative_path: &str,
    total: &mut u64,
) -> Result<(), SqliteError> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        return Err(invalid(format!(
            "{relative_path}: symlinks are not allowed in a page bundle"
        )));
    }
    let size = metadata.len();
    if size > MAX_FILE_BYTES {
        return Err(invalid(format!(
            "{relative_path}: {size} bytes exceeds the {MAX_FILE_BYTES} byte per-file limit"
        )));
    }
    *total += size;
    if *total > MAX_BUNDLE_BYTES {
        return Err(invalid(format!(
            "bundle exceeds the {MAX_BUNDLE_BYTES} byte total limit"
        )));
    }
    std::fs::copy(source, target)?;
    Ok(())
}

/// Every regular file under `dir` (sorted, forward-slash relative paths)
/// with size and content hash, `page.json` excluded. The replicator runs
/// the same walk over an assembled bundle and requires equality with the
/// manifest, so this is the definition of "the bundle matches".
pub fn collect_files(dir: &Path) -> Result<Vec<PublishedFile>, SqliteError> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<PublishedFile>) -> Result<(), SqliteError> {
        let mut entries: Vec<_> = std::fs::read_dir(current)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                walk(root, &path, out)?;
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|error| SqliteError::Other(error.to_string()))?
                .components()
                .map(|component| component.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if relative == PAGE_MANIFEST_FILE || relative == PAGE_ERROR_FILE {
                continue;
            }
            let bytes = std::fs::read(&path)?;
            out.push(PublishedFile {
                path: relative,
                bytes: bytes.len() as u64,
                sha256: hex::encode(sha2::Sha256::digest(&bytes)),
            });
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, dir, &mut files)?;
    Ok(files)
}

// ---------------------------------------------------------------------------
// Preview image
// ---------------------------------------------------------------------------

/// The request's own preview: a regular file under the per-file limit
/// (checked from metadata, before anything is read) that is a 1200x630 PNG
/// or JPEG by its header.
pub(crate) fn check_og_source(source: &Path) -> Result<ImageInfo, SqliteError> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        return Err(invalid("og_image must not be a symlink"));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(invalid(format!(
            "og_image: {} bytes exceeds the {MAX_FILE_BYTES} byte per-file limit",
            metadata.len()
        )));
    }
    verify_og_source(source).map_err(invalid)
}

/// How the preview card is laid out on the page that gets rasterized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OgCanvas {
    /// The page is exactly 1200x630: what Chrome screenshots with
    /// `--window-size=1200,630`.
    Exact,
    /// A square 1200x1200 page with the 1200x630 card centered vertically,
    /// so a plain center crop of Quick Look's square thumbnail is the card.
    SquareCentered,
}

/// The HTML card the preview image is rendered from: Matte Beige ground,
/// Deep Green ink, the title large, the public address as a footer.
///
/// Every length is in `vw`. Quick Look lays the page out at a viewport of
/// its own choosing and scales the bitmap to the requested width, so pixel
/// units drift (a 630px card came out ~730 rows tall); viewport units keep
/// the card at the same fraction of the output whatever the viewport was.
/// At 1200px wide, 1vw is 12px: the card is 52.5vw (630px) tall with
/// 6vw/7vw (72px/84px) padding.
pub fn og_card_html(title: &str, username: &str, slug: &str, canvas: OgCanvas) -> String {
    let title_len = title.chars().count();
    // 104px / 80px / 64px / 52px at 1200 wide.
    let font_size = if title_len <= 24 {
        "8.6667vw"
    } else if title_len <= 48 {
        "6.6667vw"
    } else if title_len <= 80 {
        "5.3333vw"
    } else {
        "4.3333vw"
    };
    let (page_height, card_top) = match canvas {
        OgCanvas::Exact => ("52.5vw", "0"),
        // (100vw - 52.5vw) / 2: rows 285..915 of a 1200-wide square.
        OgCanvas::SquareCentered => ("100vw", "23.75vw"),
    };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<style>\
html,body{{margin:0;padding:0;width:100vw;height:{page_height};overflow:hidden;background:#DAD0AF;}}\
main{{position:absolute;left:0;top:{card_top};width:100vw;height:52.5vw;box-sizing:border-box;\
padding:6vw 7vw;display:flex;flex-direction:column;justify-content:space-between;color:#024645;\
font-family:'Iowan Old Style','Palatino Linotype',Palatino,Georgia,'Times New Roman',serif;}}\
h1{{margin:0;font-size:{font_size};line-height:1.08;font-weight:600;letter-spacing:-0.015em;\
overflow:hidden;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;}}\
footer{{font-family:ui-monospace,'SF Mono',Menlo,Monaco,monospace;font-size:2.5vw;\
letter-spacing:0.01em;opacity:.85;}}\
</style></head><body><main><h1>{title}</h1><footer>{username}.proxy.ing/p/{slug}</footer></main></body></html>\n",
        title = escape_html(title),
        username = escape_html(username),
        slug = escape_html(slug),
    )
}

/// Rasterize the generated card to a 1200x630 PNG at `output` (the card
/// page is written beside it and removed again). Chrome first, then Quick
/// Look and sips; either way the result must verify as 1200x630 or the
/// caller publishes without a preview and the reason comes back as a
/// warning. The PNG is an intermediate: `prepare_og_image` turns it into
/// the served `og.jpg`.
pub(crate) async fn render_og_image(
    title: &str,
    username: &str,
    slug: &str,
    output: &Path,
) -> Result<ImageInfo, String> {
    let Some(dir) = output.parent() else {
        return Err("preview output has no parent directory".to_string());
    };
    // The pages tree may be a symlink. Give both renderers the same physical
    // directory for the input card and the not-yet-created screenshot.
    let dir = dir
        .canonicalize()
        .map_err(|error| format!("preview directory: {error}"))?;
    let output = dir.join(output.file_name().ok_or("missing preview filename")?);
    let card = dir.join(OG_CARD_FILE);
    let chrome_card = og_card_html(title, username, slug, OgCanvas::Exact);
    let result = match render_og_with_chrome(&card, &chrome_card, &output).await {
        Ok(info) => Ok(info),
        Err(chrome_error) => {
            let quicklook_card = og_card_html(title, username, slug, OgCanvas::SquareCentered);
            match render_og_with_quicklook(&card, &quicklook_card, &output).await {
                Ok(info) => Ok(info),
                Err(quicklook_error) => Err(format!(
                    "preview image not rendered (chrome: {chrome_error}; quicklook: {quicklook_error})"
                )),
            }
        }
    };
    let _ = std::fs::remove_file(&card);
    if result.is_err() {
        let _ = std::fs::remove_file(output);
    }
    result
}

pub(crate) fn write_card(card: &Path, html: &str) -> Result<(), String> {
    std::fs::write(card, html).map_err(|error| format!("could not write preview card: {error}"))
}

pub(crate) async fn render_og_with_chrome(
    card: &Path,
    html: &str,
    output: &Path,
) -> Result<ImageInfo, String> {
    if !Path::new(CHROME_BINARY).is_file() {
        return Err("Google Chrome is not installed".to_string());
    }
    write_card(card, html)?;
    let profile = std::env::temp_dir().join(format!("proxy-pages-chrome-{}", uuid::Uuid::new_v4()));
    let mut command = tokio::process::Command::new(CHROME_BINARY);
    command
        .arg("--headless=new")
        .arg("--disable-gpu")
        .arg("--no-sandbox")
        .arg("--hide-scrollbars")
        .arg("--no-first-run")
        .arg("--disable-background-networking")
        .arg("--force-device-scale-factor=1")
        .arg(format!("--window-size={OG_WIDTH},{OG_HEIGHT}"))
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--screenshot={}", output.display()))
        .arg(format!("file://{}", card.display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let result = run_chrome_until_screenshot(command, output).await;
    let _ = std::fs::remove_dir_all(&profile);
    result?;
    verify_og_source(output)
}

/// Run Chrome until the screenshot exists or the process exits. Chrome's new
/// headless mode on macOS (152 at the time of writing) writes the PNG within
/// a couple of seconds and then never exits, whatever flags it is given, so
/// process exit alone would always cost the full timeout. A valid,
/// size-stable PNG on disk is the completion signal; the child is killed
/// once it lands.
pub(crate) async fn run_chrome_until_screenshot(
    mut command: tokio::process::Command,
    output: &Path,
) -> Result<(), String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("chrome failed to start: {error}"))?;
    let deadline = tokio::time::Instant::now() + OG_RENDER_TIMEOUT;
    let mut last_size: Option<u64> = None;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("chrome exited with {status}"))
            };
        }
        if let Ok(metadata) = std::fs::metadata(output) {
            let size = metadata.len();
            if size > 0 && last_size == Some(size) && verify_og_source(output).is_ok() {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Ok(());
            }
            last_size = Some(size);
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(format!(
                "chrome timed out after {}s",
                OG_RENDER_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(OG_RENDER_POLL).await;
    }
}

/// Quick Look thumbnails an HTML file into a 1200x1200 square whatever the
/// page's own height, so `html` must be the [`OgCanvas::SquareCentered`]
/// card: the 630-row block sits at rows 285..915 and sips' default center
/// crop (`-c 630 1200`) lifts exactly that block. Top-anchoring with
/// `--cropOffset` was measured to be unreliable (an offset of 0 reads as
/// unset), and the old 630px-tall card came out ~730 rows tall, so the
/// centered square layout is what makes this path produce a real card.
pub(crate) async fn render_og_with_quicklook(
    card: &Path,
    html: &str,
    output: &Path,
) -> Result<ImageInfo, String> {
    let Some(dir) = card.parent() else {
        return Err("preview card has no parent directory".to_string());
    };
    write_card(card, html)?;
    let mut qlmanage = tokio::process::Command::new("/usr/bin/qlmanage");
    qlmanage
        .arg("-t")
        .arg("-s")
        .arg(OG_WIDTH.to_string())
        .arg("-o")
        .arg(dir)
        .arg(card)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    run_with_timeout(qlmanage, "qlmanage").await?;

    // qlmanage names its thumbnail after the input file.
    let thumbnail = dir.join(format!("{OG_CARD_FILE}.png"));
    if !thumbnail.is_file() {
        return Err("qlmanage produced no thumbnail".to_string());
    }
    let mut sips = tokio::process::Command::new("/usr/bin/sips");
    sips.arg("-c")
        .arg(OG_HEIGHT.to_string())
        .arg(OG_WIDTH.to_string())
        .arg(&thumbnail)
        .arg("--out")
        .arg(output)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let cropped = run_with_timeout(sips, "sips").await;
    let _ = std::fs::remove_file(&thumbnail);
    cropped?;
    verify_og_source(output)
}

// ---------------------------------------------------------------------------
// Head injection
// ---------------------------------------------------------------------------

pub use crate::pages::head::prepare_index_html;
