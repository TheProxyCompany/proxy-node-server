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
    (StatusCode::NOT_FOUND, "profile unavailable").into_response()
}

/// Public, unauthenticated GET/HEAD router over a pages store, with its
/// routes spelled out under `prefix` (`/client/p` or `/p`) so the caller
/// `merge`s it. Absolute routes rather than `nest` because axum nests an
/// inner `/` as the bare prefix only: `/p` would list pages and `/p/` would
/// 404. Every redirect it emits targets the public `/p/` shape, which also
/// resolves locally through the `/p` mount.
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

/// One mount of the public router. `public_ingress` is what the `/client/p`
/// mount is: requests that came down a device tunnel from the edge, where
/// a `draft` page must not be seen. The `/p` mount is direct (localhost)
/// ingress, the owner's own preview of a draft.
pub(crate) struct Endpoint {
    store: Arc<PagesStore>,
    public_ingress: bool,
}

impl Endpoint {
    /// Whether this request reached us from the public internet: the mount
    /// says so, or the request carries the headers Cloudflare stamps on
    /// everything it forwards (belt and braces, should tunnel ingress ever
    /// target the `/p` mount directly).
    fn is_public(&self, headers: &HeaderMap) -> bool {
        self.public_ingress
            || headers.contains_key("cf-ray")
            || headers.contains_key("cf-connecting-ip")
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
        entries.retain(|entry| entry.visibility == publish::Visibility::Public);
    }
    if entries.is_empty() {
        return not_found_from(&store, false);
    }
    let html = render_index_html(&entries, !public).into_bytes();
    let etag = etag_for(&html);
    let response = if if_none_match_matches(&headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else if method == Method::HEAD {
        head_response(html.len() as u64)
    } else {
        Body::from(html).into_response()
    };
    let mut response = with_page_headers(response, INDEX_FILE, &etag, &store, None);
    if !public {
        // The owner’s listing includes drafts and unlisted pages.
        mark_private(&mut response);
    }
    response
}

fn mark_private(response: &mut Response) {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(PRIVATE_CACHE),
    );
}

/// A bare `/p/<slug>` redirects to the directory shape so relative asset
/// links inside `index.html` resolve. The edge must pass this 3xx through
/// as-is: it is neither an origin failure nor something to cache.
pub(crate) async fn slug_root(
    State(endpoint): State<Arc<Endpoint>>,
    UrlPath(slug): UrlPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    serve(endpoint, slug, String::new(), method, headers, true).await
}

fn page_redirect(path: &str) -> Response {
    (
        [(header::CACHE_CONTROL, PRIVATE_CACHE)],
        Redirect::permanent(path),
    )
        .into_response()
}

pub(crate) async fn slug_index(
    State(endpoint): State<Arc<Endpoint>>,
    UrlPath(slug): UrlPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    serve(endpoint, slug, String::new(), method, headers, false).await
}

pub(crate) async fn slug_file(
    State(endpoint): State<Arc<Endpoint>>,
    UrlPath((slug, path)): UrlPath<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    serve(endpoint, slug, path, method, headers, false).await
}

/// Resolve on the blocking pool, answer 304 and HEAD from the file's
/// metadata alone, and read the bytes only for a GET that needs them. A
/// public route on someone's laptop must not spend a file read plus a hash
/// per anonymous request; the bundle's small `page.json` is the one
/// exception, hashed for the version header. A directory named without its
/// trailing slash redirects to the public `/p/` shape, exactly as the bare
/// slug does. A slug this Mac has positively seen removed 404s with
/// [`PAGES_STATE_HEADER`]`: removed`; a `draft` asked for from the public
/// internet 404s with `: draft`; any other miss is a plain 404 the edge
/// walks past to the next Mac.
///
/// An `index.html` whose manifest says `index_prepared: false` (a page
/// written into its folder) is served with the link-preview head tags
/// injected on the way out, from the manifest, so the author's bytes on
/// disk stay their own and every Mac emits the same document. Its ETag
/// carries the manifest version so a republish changes it.
pub(crate) async fn serve(
    endpoint: Arc<Endpoint>,
    slug: String,
    rest: String,
    method: Method,
    headers: HeaderMap,
    bare_slug: bool,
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
            let manifest = match &target {
                Some(PageTarget::File(_) | PageTarget::Directory) => read_manifest(&store, &slug),
                _ => None,
            };
            (target, manifest)
        }
    })
    .await;
    let (target, manifest) = match resolved {
        Ok((Some(PageTarget::Missing { removed }), _)) => {
            return not_found_with(&store, removed.then_some("removed"));
        }
        Ok((Some(target), manifest)) => (target, manifest),
        Ok((None, _)) | Err(_) => return not_found_with(&store, None),
    };
    let version = manifest.as_ref().map(|(_, version)| version.clone());
    let record = manifest.and_then(|(record, _)| record);
    let visibility = record
        .as_ref()
        .map(|record| record.visibility)
        .unwrap_or(publish::Visibility::Draft);
    if public && visibility == publish::Visibility::Draft {
        return not_found_with(&store, Some("draft"));
    }
    if bare_slug {
        return page_redirect(&format!("/p/{slug}/"));
    }
    let PageTarget::File(file) = target else {
        return page_redirect(&format!("/p/{slug}/{rest}/"));
    };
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
    let response = if if_none_match_matches(&headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else if method == Method::HEAD && !inject {
        head_response(file.len)
    } else {
        match tokio::fs::read(&file.path).await {
            Ok(bytes) => {
                let bytes = match (&record, inject) {
                    (Some(record), true) => {
                        let html = String::from_utf8_lossy(&bytes);
                        let meta = publish::PageMeta::from_record(record);
                        publish::prepare_index_html(&html, &meta).into_bytes()
                    }
                    _ => bytes,
                };
                if method == Method::HEAD {
                    head_response(bytes.len() as u64)
                } else {
                    Body::from(bytes).into_response()
                }
            }
            Err(_) => return not_found_with(&store, None),
        }
    };
    let mut response = with_page_headers(
        response,
        &file.relative_path,
        &etag,
        &store,
        version.as_deref(),
    );
    if visibility == publish::Visibility::Draft {
        mark_private(&mut response);
    }
    if visibility == publish::Visibility::Link {
        response
            .headers_mut()
            .insert(ROBOTS_HEADER, HeaderValue::from_static("noindex"));
    }
    response
}

/// The bundle's manifest, if it is on disk: the parsed record (`None`
/// for a manifest that does not parse) and the version, sha256 of the
/// exact bytes, which is sent even when the record does not parse.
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

/// A plain 404. `no-store` keeps any cache between the edge and this Mac
/// from replaying one Mac's "not here" to the walk over the others.
pub fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, PRIVATE_CACHE),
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

/// [`not_found`] stamped with the store's device tag and, when `state` is
/// given, with [`PAGES_STATE_HEADER`] (`removed` or `draft`: both tell the
/// edge to drop any copy it holds).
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

/// Content type, ETag, cache, sniffing and sandbox headers for something
/// served at `relative_path`; `Vary: Accept-Encoding` for HTML entry files;
/// the device tag and the bundle version when known. Every 200, 304 and
/// HEAD answer passes through here, so the sandbox CSP is set at one choke
/// point, as the router does at the edge.
pub fn with_page_headers(
    mut response: Response,
    relative_path: &str,
    etag: &str,
    store: &PagesStore,
    version: Option<&str>,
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
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(PUBLISHED_CACHE),
    );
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

/// RFC 9110 `If-None-Match`: `*`, or a comma-separated list of entity tags,
/// compared weakly (a `W/` prefix on the request side still matches).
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

#[cfg(test)]
mod tests {
    use super::*;

    async fn check(store: &PagesStore, slug: &str, status: StatusCode, cache: &str) -> Response {
        use tower::ServiceExt;
        let response = public_router("/client/p", Arc::new(store.clone()))
            .oneshot(
                axum::http::Request::get(format!("/client/p/{slug}/"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        println!(
            "GET /client/p/{slug}/ {} {:?}",
            response.status(),
            response.headers()
        );
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CACHE_CONTROL], cache);
        response
    }

    async fn register(store: &PagesStore, slug: &str, visibility: &str) {
        let dir = store.slug_dir(slug);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(PAGE_CONFIG_FILE),
            format!("visibility: {visibility}\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join(INDEX_FILE),
            "<html><head><title>Proof</title></head><body>folder-first</body></html>",
        )
        .unwrap();
        check(store, slug, StatusCode::NOT_FOUND, "private, no-store").await;
        let outcome = folder::sync_slug::<publish::DummyPagesPool>(
            store,
            None,
            slug,
            folder::SyncOptions {
                username: Some("sample".into()),
                force: false,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, folder::SyncOutcome::Published(_)),
            "{outcome:?}"
        );
        let record = read_manifest(store, slug).unwrap().0.unwrap();
        assert_eq!(record.visibility.as_str(), visibility);
        println!("{slug}/page.json registered visibility={visibility}");
    }

    #[tokio::test]
    async fn folder_first_public_page_registers_and_serves_cacheable_html() {
        let root = tempfile::tempdir().unwrap();
        let store = PagesStore::new(root.path());
        register(&store, "published", "public").await;
        let response = check(&store, "published", StatusCode::OK, "public, max-age=60").await;
        assert!(!response.headers().contains_key(ROBOTS_HEADER));
        let body = axum::body::to_bytes(response.into_body(), MAX_FILE_BYTES as usize)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("folder-first"));
    }

    #[tokio::test]
    async fn draft_and_missing_pages_fail_closed_uncached() {
        let root = tempfile::tempdir().unwrap();
        let store = PagesStore::new(root.path());
        register(&store, "unpublished", "draft").await;
        let response = check(
            &store,
            "unpublished",
            StatusCode::NOT_FOUND,
            "private, no-store",
        )
        .await;
        assert_eq!(response.headers()[PAGES_STATE_HEADER], "draft");
        check(&store, "absent", StatusCode::NOT_FOUND, "private, no-store").await;
        store.mark_removed("withdrawn").unwrap();
        let response = check(
            &store,
            "withdrawn",
            StatusCode::NOT_FOUND,
            "private, no-store",
        )
        .await;
        assert_eq!(response.headers()[PAGES_STATE_HEADER], "removed");
    }
}
