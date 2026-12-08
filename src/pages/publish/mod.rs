//! Publishing a page bundle: copy the source into the store, make
//! `index.html` a complete document with link-preview metadata, produce the
//! 1200x630 preview image as `og.jpg`, and record the page in `page.json` +
//! `pages.json`.
//!
//! The bundle is assembled in a staging directory next to the slug directory
//! and swapped in at the end, so a failed publish never leaves a half-written
//! page being served.

#![allow(unused_imports)]
pub mod stage;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use super::folder::{PageConfig, SyncOptions, SyncOutcome, sync_slug};
use super::image::IconInfo;
use super::image::{
    ImageInfo, OG_RENDER_TIMEOUT, OgImage, prepare_og_image, run_with_timeout, verify_og_source,
};
use super::store::store_guard;
use super::{
    INDEX_FILE, MAX_FILE_BYTES, OG_IMAGE_FILE, PAGE_ERROR_FILE, PAGE_MANIFEST_FILE, PagesStore,
    escape_html, is_valid_path_component, is_valid_slug,
};
use crate::mesh_sync::host::MeshPoolHost;
use crate::sqlite::SqliteError;

pub use super::image::{OG_HEIGHT, OG_WIDTH};

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_DESCRIPTION_CHARS: usize = 300;
pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const CHROME_BINARY: &str =
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
pub(crate) const OG_RENDER_POLL: Duration = Duration::from_millis(200);
/// The card page the preview is rasterized from, transient and a dotfile:
/// the bundle copy skips dotfiles, so no asset can share its name and
/// nothing of the render survives into the published bundle.
pub(crate) const OG_CARD_FILE: &str = ".og-card.html";

/// What the CLI hands over. Exactly one of `source_dir` / `source_html` is
/// set; both must be absolute.
#[derive(Debug, Clone)]
pub struct PublishRequest {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub source_dir: Option<PathBuf>,
    pub source_html: Option<PathBuf>,
    /// A ready-made 1200x630 PNG or JPEG. When absent the preview is
    /// rendered from the title. Either way the bundle ships it as `og.jpg`.
    pub og_image: Option<PathBuf>,
    pub username: String,
    /// Who may see the page. `proxy page publish` defaults to `public`.
    pub visibility: Visibility,
}

/// Who may see a page. Set in the bundle's `page.yaml`; carried in
/// `page.json` so every Mac serves it the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Only the owner: served on the owner's own Macs, never through the
    /// edge. What a new folder starts as.
    Draft,
    /// Anyone with the link. Unlisted and `noindex`.
    Link,
    /// Listed on `<username>.proxy.ing/p/` and indexable. What every page
    /// published before visibility existed is read as.
    #[default]
    Public,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Link => "link",
            Self::Public => "public",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "draft" | "private" => Some(Self::Draft),
            "link" | "unlisted" => Some(Self::Link),
            "public" | "listed" => Some(Self::Public),
            _ => None,
        }
    }
}

/// Where the served `og.jpg` came from: the bundle's own image, or the
/// card rendered from the title (re-rendered when the title changes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OgSource {
    #[default]
    Bundle,
    Rendered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PublishedFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// `page.json`: the full record for one published page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRecord {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub published_at: String,
    pub username: String,
    pub url: String,
    pub og_image: bool,
    /// Absolute `https` URL of `og.jpg`, `?v=<version>` included.
    #[serde(default)]
    pub og_image_url: Option<String>,
    /// Absolute `https` URL of the bundle's `icon.png` when it qualifies.
    #[serde(default)]
    pub icon_url: Option<String>,
    pub files: Vec<PublishedFile>,
    #[serde(default)]
    pub visibility: Visibility,
    /// `true` when `index.html` on disk already carries the link-preview
    /// head tags (every bundle published before the folder flow rewrote
    /// the file at publish time); `false` when the tags are injected as
    /// the file is served and the author's bytes stay untouched.
    #[serde(default = "default_true")]
    pub index_prepared: bool,
    #[serde(default)]
    pub og_source: OgSource,
    /// Edge length of the bundle's `icon.png` when it qualifies.
    #[serde(default)]
    pub icon_size: Option<u32>,
    /// What the publish could not do (no preview rendered, an icon that
    /// does not qualify): the page still serves.
    #[serde(default)]
    pub warnings: Vec<String>,
}

pub(crate) fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct PublishOutcome {
    pub record: PageRecord,
    pub local_dir: PathBuf,
    pub warnings: Vec<String>,
    /// The exact bytes written to `<slug>/page.json`: what the
    /// `page_manifests` row carries and what every replica reproduces.
    pub page_json: Vec<u8>,
    /// Hex sha256 of `page_json`: the page's version everywhere.
    pub version: String,
}

/// Public URL of a page: `https://<username>.proxy.ing/p/<slug>/`.
pub fn page_url(username: &str, slug: &str) -> String {
    format!("https://{username}.proxy.ing/p/{slug}/")
}

/// The metadata injected into a page's `<head>`.
#[derive(Debug, Clone)]
pub struct PageMeta {
    pub title: String,
    pub description: String,
    pub username: String,
    pub slug: String,
    pub og_image: Option<OgImage>,
    pub icon: Option<IconInfo>,
}

impl PageMeta {
    /// The head metadata a manifest implies: the served `og.jpg` is always
    /// a 1200x630 JPEG whose `?v=` is the first eight hex of its sha256,
    /// the same hash the manifest lists for the file.
    pub fn from_record(record: &PageRecord) -> Self {
        let og_image = record
            .og_image
            .then(|| record.files.iter().find(|file| file.path == OG_IMAGE_FILE))
            .flatten()
            .map(|file| OgImage {
                file: OG_IMAGE_FILE.to_string(),
                mime: "image/jpeg",
                width: OG_WIDTH,
                height: OG_HEIGHT,
                version: file.sha256.chars().take(8).collect(),
            });
        let icon = record.icon_url.as_ref().map(|_| IconInfo {
            file: super::image::ICON_FILE.to_string(),
            size: record.icon_size.unwrap_or(super::image::MIN_ICON_PX),
        });
        Self {
            title: record.title.clone(),
            description: record.description.clone(),
            username: record.username.clone(),
            slug: record.slug.clone(),
            og_image,
            icon,
        }
    }

    pub fn url(&self) -> String {
        page_url(&self.username, &self.slug)
    }

    /// `<page url>og.jpg?v=<version>`: the version query makes crawlers
    /// that cache an image by URL refetch after a republish.
    pub fn og_image_url(&self) -> Option<String> {
        self.og_image
            .as_ref()
            .map(|image| format!("{}{}?v={}", self.url(), image.file, image.version))
    }

    pub fn icon_url(&self) -> Option<String> {
        self.icon
            .as_ref()
            .map(|icon| format!("{}{}", self.url(), icon.file))
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> SqliteError {
    SqliteError::InvalidArgument(message.into())
}

/// Validate the request, stage the bundle, render or convert the preview,
/// rewrite `index.html`, then swap the staging directory in and record the
/// page. Chrome (or the Quick Look fallback) and sips run as child
/// processes, hence async; the file work runs on the blocking pool.
///
/// Without proxy.db the page is recorded in `pages.json` only (the
/// standalone shape tests use). [`publish_with_db`] is what the CLI calls:
/// it also writes the `page_manifests` row and its mesh op in the same
/// transaction as the swap, so the publish replicates.
pub async fn publish(
    store: &PagesStore,
    request: PublishRequest,
) -> Result<PublishOutcome, SqliteError> {
    publish_inner::<DummyPagesPool>(store, request, None).await
}

/// [`publish`], recording the manifest row and its replication op in one
/// transaction with the swap ([`super::manifest::commit_publish`]) and
/// deriving `pages.json` from the rows.
pub async fn publish_with_db<P: MeshPoolHost>(
    store: &PagesStore,
    request: PublishRequest,
    pool: Arc<P>,
) -> Result<PublishOutcome, SqliteError> {
    publish_inner(store, request, Some(pool)).await
}

pub(crate) async fn publish_inner<P: MeshPoolHost>(
    store: &PagesStore,
    request: PublishRequest,
    pool: Option<Arc<P>>,
) -> Result<PublishOutcome, SqliteError> {
    validate_request(&request)?;
    let username = request.username.trim().to_ascii_lowercase();
    if !is_valid_username(&username) {
        return Err(invalid(format!("invalid proxy.ing username '{username}'")));
    }

    store.ensure_root_dir()?;
    let staging = store.root().join(format!(
        ".staging-{}-{}",
        request.slug,
        uuid::Uuid::new_v4()
    ));
    let staged = tokio::task::spawn_blocking({
        let request = request.clone();
        let staging = staging.clone();
        move || stage_for_publish(&request, &staging)
    })
    .await
    .map_err(|error| SqliteError::Other(format!("page staging task join error: {error}")))?;
    let prepared = match staged {
        Ok(()) => stage_request_preview(&request, &staging).await,
        Err(error) => Err(error),
    };
    let swapped = match prepared {
        Ok(()) => tokio::task::spawn_blocking({
            let store = store.clone();
            let slug = request.slug.clone();
            let staging = staging.clone();
            move || swap_staged(&store, &slug, &staging)
        })
        .await
        .map_err(|error| SqliteError::Other(format!("page swap task join error: {error}")))?,
        Err(error) => Err(error),
    };
    if let Err(error) = swapped {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }

    // The bundle is in its folder now; from here on it is the folder flow,
    // exactly as if the files had been written there by hand.
    let outcome = sync_slug(
        store,
        pool,
        &request.slug,
        SyncOptions {
            username: Some(username),
            force: true,
        },
    )
    .await?;
    match outcome {
        SyncOutcome::Published(outcome) => Ok(*outcome),
        SyncOutcome::Invalid(message) => Err(invalid(message)),
        SyncOutcome::Unchanged { .. } => Err(SqliteError::Other(
            "publish recorded nothing: the bundle is already the served version".to_string(),
        )),
        SyncOutcome::Pending { .. } => Err(SqliteError::Other(
            "publish skipped: a newer version of this slug is replicating to this Mac".to_string(),
        )),
        SyncOutcome::Missing | SyncOutcome::Incomplete => Err(SqliteError::Other(
            "publish skipped: the staged bundle is not in place".to_string(),
        )),
    }
}

/// The blocking front half of a publish: copy the source into `staging`
/// and write `page.yaml` from the request. Nothing is recorded here;
/// [`sync_slug`] does that once the folder is in place.
pub(crate) fn stage_for_publish(
    request: &PublishRequest,
    staging: &Path,
) -> Result<(), SqliteError> {
    stage_source(request, staging)?;
    PageConfig {
        visibility: Some(request.visibility),
        title: Some(request.title.trim().to_string()),
        description: Some(request.description.trim().to_string()).filter(|d| !d.is_empty()),
    }
    .write(staging)
}

/// The request's own preview image, when it gave one, becomes the staged
/// `og.jpg` outright (a bundle `og.png` stays an ordinary asset: the
/// explicit image wins, and being newer, keeps winning on later syncs).
pub(crate) async fn stage_request_preview(
    request: &PublishRequest,
    staging: &Path,
) -> Result<(), SqliteError> {
    let Some(source) = &request.og_image else {
        return Ok(());
    };
    let info = check_og_source(source)?;
    let target = staging.join(OG_IMAGE_FILE);
    let _ = std::fs::remove_file(&target);
    prepare_og_image(source, info, &target)
        .await
        .map_err(SqliteError::Other)?;
    Ok(())
}

/// Carry the slug's current `page.json` into `staging` (so the folder
/// flow reads the swap as an edit of the recorded page, not a stranger's
/// folder) and swap staging in under the store lock.
pub(crate) fn swap_staged(
    store: &PagesStore,
    slug: &str,
    staging: &Path,
) -> Result<(), SqliteError> {
    let current_manifest = store.slug_dir(slug).join(PAGE_MANIFEST_FILE);
    if current_manifest.is_file() {
        std::fs::copy(&current_manifest, staging.join(PAGE_MANIFEST_FILE))?;
    }
    let _guard = store_guard();
    store.swap_in(staging, slug)
}

pub(crate) fn validate_request(request: &PublishRequest) -> Result<(), SqliteError> {
    if !is_valid_slug(&request.slug) {
        return Err(invalid(format!(
            "invalid slug '{}': use 1-64 lowercase letters, digits and hyphens",
            request.slug
        )));
    }
    let title = request.title.trim();
    if title.is_empty() {
        return Err(invalid("title is required"));
    }
    if title.chars().count() > MAX_TITLE_CHARS {
        return Err(invalid(format!(
            "title exceeds {MAX_TITLE_CHARS} characters"
        )));
    }
    if request.description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(invalid(format!(
            "description exceeds {MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    match (&request.source_dir, &request.source_html) {
        (Some(_), Some(_)) => {
            return Err(invalid("pass either source_dir or source_html, not both"));
        }
        (None, None) => return Err(invalid("source_dir or source_html is required")),
        (Some(dir), None) => {
            if !dir.is_absolute() {
                return Err(invalid("source_dir must be an absolute path"));
            }
            if !dir.is_dir() {
                return Err(invalid(format!(
                    "source_dir {} is not a directory",
                    dir.display()
                )));
            }
            if !dir.join(INDEX_FILE).is_file() {
                return Err(invalid(format!(
                    "source_dir {} has no index.html",
                    dir.display()
                )));
            }
        }
        (None, Some(file)) => {
            if !file.is_absolute() {
                return Err(invalid("source_html must be an absolute path"));
            }
            if !file.is_file() {
                return Err(invalid(format!(
                    "source_html {} is not a file",
                    file.display()
                )));
            }
        }
    }
    if let Some(image) = &request.og_image
        && !image.is_absolute()
    {
        return Err(invalid("og_image must be an absolute path"));
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct DummyPagesPool;
impl crate::mesh_sync::host::MeshDbHost for DummyPagesPool {
    fn sqlite_conn(&self) -> &rusqlite::Connection {
        unreachable!()
    }
    fn data_dir(&self) -> &std::path::Path {
        unreachable!()
    }
    fn mesh_context(&self) -> Option<std::sync::Arc<crate::mesh_sync::context::MeshContext>> {
        None
    }
    fn with_immediate_transaction<T>(
        &self,
        _: &'static str,
        _: impl FnOnce() -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        unreachable!()
    }
    fn emit_row_upsert_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn emit_row_delete_keyed(&self, _: &str, _: &[(&str, &str)]) -> Result<(), SqliteError> {
        unreachable!()
    }
    fn publish_mesh_head(&self) {}
    fn device_key_is_trusted(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn device_is_retired(&self, _: &str) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn agent_id_for_device(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn verifying_key_for(&self, _: &str) -> Result<Option<Vec<u8>>, SqliteError> {
        Ok(None)
    }
    fn mesh_scope_text(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn device_trust_source(&self, _: &str) -> Result<Option<String>, SqliteError> {
        Ok(None)
    }
    fn mark_device_trust_source(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn trust_device_key(&self, _: &str, _: &[u8; 33]) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn set_mesh_scope(&self, _: &str, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn upsert_gossiped_device_key(
        &self,
        _: &str,
        _: &[u8; 33],
        _: &str,
    ) -> Result<bool, SqliteError> {
        Ok(false)
    }
    fn replace_vouched_device_keys(
        &self,
        _: &str,
        _: &[(String, [u8; 33])],
    ) -> Result<usize, SqliteError> {
        Ok(0)
    }
    fn delete_device_vouches(&self, _: &str) -> Result<(), SqliteError> {
        Ok(())
    }
    fn device_ids_for_trust_source(&self, _: &str) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
    fn set_always_on_devices(
        &self,
        _: &std::collections::HashSet<String>,
    ) -> Result<(), SqliteError> {
        Ok(())
    }
    fn demote_device_trust_source_except(
        &self,
        _: &str,
        _: &std::collections::HashSet<String>,
    ) -> Result<Vec<String>, SqliteError> {
        Ok(Vec::new())
    }
}
impl crate::mesh_sync::host::MeshPoolHost for DummyPagesPool {
    type Db = DummyPagesPool;
    fn get(&self) -> Result<Self::Db, SqliteError> {
        unreachable!()
    }
    fn data_dir(&self) -> &std::path::Path {
        unreachable!()
    }
    fn mesh_context(&self) -> Option<std::sync::Arc<crate::mesh_sync::context::MeshContext>> {
        None
    }
    fn with_oplog_transaction<T>(
        &self,
        _: &'static str,
        _: impl FnOnce(&rusqlite::Connection) -> Result<T, SqliteError>,
    ) -> Result<T, SqliteError> {
        unreachable!()
    }
}

pub use stage::*;
