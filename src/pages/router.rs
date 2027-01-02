#![allow(unused_imports)]
use super::*;

async fn serve_profile_json(
    State(endpoint): State<Arc<Endpoint>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let public = endpoint.is_public(&headers);
    if let Some(handler) = endpoint.store.profile_handler() {
        return handler(public, &method, &headers);
    }
    (
        StatusCode::NOT_FOUND,
        [(header::CACHE_CONTROL, PRIVATE_NO_STORE)],
        "profile unavailable",
    )
        .into_response()
}

/// Public, unauthenticated GET/HEAD router mounted at `prefix` (`/client/p` or `/p`).
pub fn public_router(prefix: &str, store: Arc<PagesStore>) -> Router {
    let prefix = prefix.trim_end_matches('/');
    assert!(
        prefix.starts_with('/'),
        "pages router prefix must be absolute, got {prefix:?}"
    );
    let endpoint = Arc::new(Endpoint {
        store,
        public_ingress: prefix == "/client/p",
    });
    let v1_profile_route = if prefix == "/client/p" {
        "/client/v1/public-profile"
    } else {
        "/v1/public-profile"
    };
    Router::new()
        .route(prefix, get(index_page))
        .route(&format!("{prefix}/"), get(index_page))
        .route(v1_profile_route, get(serve_profile_json))
        .route(
            &format!("{prefix}/{PUBLIC_PROFILE_ROUTE}"),
            get(serve_profile_json),
        )
        .route(
            &format!("{prefix}/{PUBLIC_PROFILE_FILE}"),
            get(serve_profile_json),
        )
        .route(&format!("{prefix}/{{slug}}"), get(slug_root))
        .route(&format!("{prefix}/{{slug}}/"), get(slug_index))
        .route(&format!("{prefix}/{{slug}}/{{*path}}"), get(slug_file))
        .with_state(endpoint)
}

/// Mount state: `/client/p` is public tunnel ingress; `/p` is local owner preview.
pub(crate) struct Endpoint {
    store: Arc<PagesStore>,
    public_ingress: bool,
}

impl Endpoint {
    /// True for `/client/p` or any request carrying Cloudflare ingress headers.
    fn is_public(&self, headers: &HeaderMap) -> bool {
        self.public_ingress
            || headers.contains_key("cf-ray")
            || headers.contains_key("cf-connecting-ip")
    }
}

impl PagesStore {
    pub fn can_list_publicly(&self, entry: &PageIndexEntry) -> bool {
        let dir = self.slug_dir(&entry.slug);
        entry.visibility == publish::Visibility::Public
            && is_valid_slug(&entry.slug)
            && !dir.join(PAGE_ERROR_FILE).exists()
            && folder::PageConfig::read(&dir).is_ok_and(|cfg| {
                cfg.visibility
                    .is_none_or(|v| v == publish::Visibility::Public)
            })
            && opsec::check_file_bytes(
                &entry.slug,
                format!("{}\n{}\n{}", entry.slug, entry.title, entry.description).as_bytes(),
            )
            .is_ok()
    }
}

pub(crate) async fn index_page(
    State(endpoint): State<Arc<Endpoint>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let store = Arc::clone(&endpoint.store);
    let public = endpoint.is_public(&headers);
    let mut entries = store.read_index();
    if public {
        entries.retain(|entry| store.can_list_publicly(entry));
    }
    if entries.is_empty() {
        return not_found_from(&store, false);
    }
    let html = render_index_html(&entries, !public).into_bytes();
    if public && crate::pages::opsec::check_file_bytes(INDEX_FILE, &html).is_err() {
        return not_found_from(&store, false);
    }
    let etag = etag_for(&html);
    let response = if if_none_match_matches(&headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else if method == Method::HEAD {
        head_response(html.len() as u64)
    } else {
        Body::from(html).into_response()
    };
    with_page_headers_with_cache(response, INDEX_FILE, &etag, &store, None, public)
}

/// Redirect bare `/p/<slug>` to `/p/<slug>/` so relative links resolve.
pub(crate) async fn slug_root(UrlPath(slug): UrlPath<String>) -> Response {
    if !is_valid_slug(&slug) {
        return not_found();
    }
    Redirect::permanent(&format!("/p/{slug}/")).into_response()
}

pub(crate) async fn slug_index(
    State(endpoint): State<Arc<Endpoint>>,
    UrlPath(slug): UrlPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    serve(endpoint, slug, String::new(), method, headers).await
}

pub(crate) async fn slug_file(
    State(endpoint): State<Arc<Endpoint>>,
    UrlPath((slug, path)): UrlPath<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    serve(endpoint, slug, path, method, headers).await
}

/// Resolve on the blocking pool, answer 304 and HEAD from file metadata
/// alone, and gate public ingress fail-closed: `removed` or `draft` 404s
/// evict edge copies; unrecorded non-draft folders 404 with `pending` so
/// the edge keeps durable copies and walks sibling Macs.
pub(crate) async fn serve(
    endpoint: Arc<Endpoint>,
    slug: String,
    rest: String,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let store = Arc::clone(&endpoint.store);
    let public = endpoint.is_public(&headers);
    let resolved = tokio::task::spawn_blocking({
        let store = Arc::clone(&store);
        let (slug, rest) = (slug.clone(), rest.clone());
        move || {
            let mut target = resolve_page_path(&store, &slug, &rest);
            if slug == folder::HOME_SLUG
                && matches!(target, Some(PageTarget::Missing { removed: false }))
            {
                folder::ensure_default_home_page::<crate::pages::publish::DummyPagesPool>(
                    &store, None,
                );
                target = resolve_page_path(&store, &slug, &rest);
            }
            if !public {
                let manifest = matches!(target, Some(PageTarget::File(_)))
                    .then(|| read_manifest(&store, &slug))
                    .flatten();
                return (target, manifest, None, None);
            }
            if !is_valid_slug(&slug) {
                return (None, None, None, None);
            }
            let Some(relative) = split_rest_path(&rest) else {
                return (None, None, None, None);
            };
            if relative.first().copied().is_some_and(is_internal_page_file) {
                return (None, None, None, Some("draft"));
            }
            if matches!(target, Some(PageTarget::Missing { .. })) {
                return (target, None, None, None);
            }
            let dir = store.slug_dir(&slug);
            if !std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.file_type().is_dir()) {
                return (None, None, None, None);
            }
            let draft_blocked = dir.join(PAGE_ERROR_FILE).exists()
                || !folder::PageConfig::read(&dir)
                    .is_ok_and(|cfg| cfg.visibility != Some(publish::Visibility::Draft));
            if draft_blocked {
                return (target, None, None, Some("draft"));
            }
            let manifest = read_manifest(&store, &slug);
            let Some(record) = manifest.as_ref().and_then(|(record, _)| record.as_ref()) else {
                return (target, None, None, Some("pending"));
            };
            let metadata = format!("{}\n{}", record.title, record.description);
            if record.visibility == publish::Visibility::Draft
                || opsec::check_file_bytes(PAGE_MANIFEST_FILE, metadata.as_bytes()).is_err()
            {
                return (target, None, None, Some("draft"));
            }
            let bytes = match &target {
                Some(PageTarget::File(file)) => match std::fs::read(&file.path) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => return (None, None, None, None),
                },
                _ => None,
            };
            (target, manifest, bytes, None)
        }
    })
    .await;
    let (file, manifest, bytes) = match resolved {
        Ok((_, _, _, Some(state))) => return not_found_with(&store, Some(state)),
        Ok((Some(PageTarget::File(file)), manifest, bytes, None)) => (file, manifest, bytes),
        Ok((Some(PageTarget::Directory), _, _, None)) => {
            return Redirect::permanent(&format!("/p/{slug}/{rest}/")).into_response();
        }
        Ok((Some(PageTarget::Missing { removed }), _, _, None)) => {
            return not_found_with(&store, removed.then_some("removed"));
        }
        Ok((None, _, _, None)) | Err(_) => return not_found_with(&store, None),
    };
    let version = manifest.as_ref().map(|(_, version)| version.clone());
    let record = manifest.and_then(|(record, _)| record);
    let is_index = Path::new(&file.relative_path)
        .file_name()
        .and_then(|name| name.to_str())
        == Some(INDEX_FILE);
    let inject = is_index && record.as_ref().is_some_and(|record| !record.index_prepared);
    let etag = match (&version, inject) {
        (Some(version), true) => format!(
            "\"{}-{}\"",
            file.etag.trim_matches('"'),
            &version[..8.min(version.len())]
        ),
        _ => file.etag.clone(),
    };
    let public_bytes = if public {
        let (Some(record), Some(bytes)) = (&record, bytes) else {
            return not_found_with(&store, Some("pending"));
        };
        let served = if inject {
            let html = String::from_utf8_lossy(&bytes);
            publish::prepare_index_html(&html, &publish::PageMeta::from_record(record)).into_bytes()
        } else {
            bytes
        };
        if opsec::check_file_bytes(&file.relative_path, &served).is_err() {
            return not_found_with(&store, Some("draft"));
        }
        Some(served)
    } else {
        None
    };
    let response = if if_none_match_matches(&headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else if method == Method::HEAD && !inject {
        head_response(file.len)
    } else {
        let prepared = match public_bytes {
            Some(bytes) => Ok(bytes),
            None => tokio::fs::read(&file.path)
                .await
                .map(|bytes| match (&record, inject) {
                    (Some(record), true) => {
                        let html = String::from_utf8_lossy(&bytes);
                        let meta = publish::PageMeta::from_record(record);
                        publish::prepare_index_html(&html, &meta).into_bytes()
                    }
                    _ => bytes,
                }),
        };
        match prepared {
            Ok(bytes) => {
                if method == Method::HEAD {
                    head_response(bytes.len() as u64)
                } else {
                    Body::from(bytes).into_response()
                }
            }
            Err(_) => return not_found_with(&store, None),
        }
    };
    let cacheable = public
        && record
            .as_ref()
            .is_some_and(|r| r.visibility != publish::Visibility::Draft);
    let mut response = with_page_headers_with_cache(
        response,
        &file.relative_path,
        &etag,
        &store,
        version.as_deref(),
        cacheable,
    );
    if record
        .as_ref()
        .is_some_and(|r| r.visibility == publish::Visibility::Link)
    {
        response
            .headers_mut()
            .insert(ROBOTS_HEADER, HeaderValue::from_static("noindex"));
    }
    response
}

/// Parsed `page.json` record (if valid) plus sha256 version of raw bytes.
pub(crate) fn read_manifest(
    store: &PagesStore,
    slug: &str,
) -> Option<(Option<publish::PageRecord>, String)> {
    let bytes = store.read_manifest_bytes(slug)?;
    let version = version_of(&bytes);
    Some((serde_json::from_slice(&bytes).ok(), version))
}

pub fn head_response(len: u64) -> Response {
    let mut response = Body::empty().into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    response
}

/// A plain 404. `private, no-store` keeps any shared cache between the edge
/// and this Mac from storing errors or replaying one Mac's miss.
pub fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, PRIVATE_NO_STORE),
        ],
        "not found",
    )
        .into_response()
}

/// [`not_found`] stamped with the store's device tag and, when `removed`,
/// with [`PAGES_STATE_HEADER`]`: removed`.
pub fn not_found_from(store: &PagesStore, removed: bool) -> Response {
    not_found_with(store, removed.then_some("removed"))
}

/// [`not_found`] stamped with the store's device tag and optional
/// [`PAGES_STATE_HEADER`] (`removed`/`draft` evict edge copies; `pending`
/// keeps durable copies while the edge walks sibling Macs).
pub fn not_found_with(store: &PagesStore, state: Option<&'static str>) -> Response {
    let mut response = not_found();
    stamp_device_tag(&mut response, store);
    if let Some(state) = state {
        response
            .headers_mut()
            .insert(PAGES_STATE_HEADER, HeaderValue::from_static(state));
    }
    response
}

pub(crate) fn stamp_device_tag(response: &mut Response, store: &PagesStore) {
    if let Some(value) = store
        .device_tag()
        .and_then(|tag| HeaderValue::from_str(tag).ok())
    {
        response.headers_mut().insert(PAGES_DEVICE_HEADER, value);
    }
}

/// Content type, ETag, cache, sniffing and sandbox headers for `relative_path`.
pub fn with_page_headers(
    response: Response,
    relative_path: &str,
    etag: &str,
    store: &PagesStore,
    version: Option<&str>,
) -> Response {
    with_page_headers_with_cache(response, relative_path, etag, store, version, true)
}

pub(crate) fn with_page_headers_with_cache(
    mut response: Response,
    relative_path: &str,
    etag: &str,
    store: &PagesStore,
    version: Option<&str>,
    cacheable: bool,
) -> Response {
    let is_index = Path::new(relative_path)
        .file_name()
        .and_then(|name| name.to_str())
        == Some(INDEX_FILE);
    stamp_device_tag(&mut response, store);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(mime_for_path(relative_path)),
    );
    if let Ok(value) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, value);
    }
    let cache = if cacheable {
        CACHE_CONTROL
    } else {
        PRIVATE_NO_STORE
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    if is_index {
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if let Some(value) = version.and_then(|version| HeaderValue::from_str(version).ok()) {
        headers.insert(PAGES_VERSION_HEADER, value);
    }
    response
}

/// RFC 9110 `If-None-Match` weak comparison.
pub fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(value) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    value.split(',').map(str::trim).any(|candidate| {
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
    })
}

/// Minimal HTML listing of every published page. `label_visibility` is
/// the owner's own view (a local mount), where drafts and link-only pages
/// are listed and say what they are.
pub(crate) fn render_index_html(entries: &[PageIndexEntry], label_visibility: bool) -> String {
    let mut items = String::new();
    for entry in entries {
        let visibility = if label_visibility {
            format!(" <small>{}</small>", entry.visibility.as_str())
        } else {
            String::new()
        };
        items.push_str(&format!(
            "<li><a href=\"/p/{slug}/\">{title}</a> <small>{date}</small>{visibility}</li>\n",
            slug = entry.slug,
            title = escape_html(&entry.title),
            date = escape_html(&entry.published_at),
        ));
    }
    let site = entries
        .first()
        .map(|entry| format!("{}.proxy.ing", entry.username))
        .unwrap_or_else(|| "proxy.ing".to_string());
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{site} pages</title>\
<style>body{{margin:0;padding:2rem;background:#DAD0AF;color:#024645;\
font-family:Georgia,'Times New Roman',serif;}}\
a{{color:inherit}}small{{font-family:ui-monospace,Menlo,monospace;opacity:.7;margin-left:.5rem}}\
</style></head><body><h1>{site}</h1><ul>\n{items}</ul></body></html>\n",
        site = escape_html(&site),
        items = items,
    )
}

/// Escape for HTML text and double-quoted attribute values.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
