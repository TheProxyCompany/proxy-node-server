//! Link-preview head injection: make a bundle's `index.html` a complete
//! document that carries the page's title, description, canonical URL and
//! Open Graph / Twitter card tags exactly once, at the very top of `<head>`
//! so a crawler that reads only the first couple of kilobytes still sees
//! them; a theme colour and icon links are added when the document has
//! none of its own.

use super::escape_html;
use super::publish::PageMeta;

/// Deep Green. Discord paints the embed's edge with `theme-color`.
const THEME_COLOR: &str = "#024645";

/// Make `html` a complete document whose `<head>` carries the page's title,
/// description, canonical link and Open Graph + Twitter card tags.
///
/// A body-only file (the shape an Artifact page has: `<title>`/`<style>`
/// at the top, then content) is wrapped; its leading
/// `<title>`/`<style>`/`<link>`/`<meta>`/`<script>` run is hoisted into the
/// new head. A full document keeps everything and has the tags this
/// function owns replaced in place, never duplicated. A theme colour and
/// icon links are added only when the document carries none of its own:
/// an author's palette and favicon / touch-icon set are never replaced.
pub fn prepare_index_html(html: &str, meta: &PageMeta) -> String {
    if is_full_document(html) {
        inject_into_document(html, meta)
    } else {
        wrap_body_only(html, meta)
    }
}

/// A file is a full document when its first start tag (comments and the
/// doctype skipped) opens `<html>`, `<head>` or `<body>`. Only the first tag
/// counts: an `<html>` string inside a script or later in the body says
/// nothing about the file's shape, and treating it as the document root
/// would splice a `<head>` into JavaScript.
pub(super) fn is_full_document(html: &str) -> bool {
    let mut cursor = 0;
    while let Some(tag) = next_tag(html, cursor) {
        if tag.name.starts_with('!') {
            cursor = tag.end;
            continue;
        }
        return tag.name.eq_ignore_ascii_case("html")
            || tag.name.eq_ignore_ascii_case("head")
            || tag.name.eq_ignore_ascii_case("body");
    }
    false
}

/// What a document's head already carries of the two tags [`head_block`]
/// adds only when they are absent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct DocumentHead {
    /// A `<meta name="theme-color">`; a `media`-qualified variant counts.
    pub has_theme_color: bool,
    /// A `<link>` whose `rel` names an icon: `icon`, `shortcut icon`,
    /// `apple-touch-icon` or `apple-touch-icon-precomposed`.
    pub has_icon_link: bool,
}

impl DocumentHead {
    /// Scan a head fragment. Script and style contents are text, so a tag
    /// spelled inside them does not count.
    pub(super) fn scan(fragment: &str) -> Self {
        let mut found = Self::default();
        let mut cursor = 0;
        while let Some(tag) = next_tag(fragment, cursor) {
            let text = &fragment[tag.start..tag.end];
            if tag.name.eq_ignore_ascii_case("meta") {
                found.has_theme_color |= attr_value(text, "name")
                    .is_some_and(|name| name.eq_ignore_ascii_case("theme-color"));
            } else if tag.name.eq_ignore_ascii_case("link") {
                found.has_icon_link |= is_icon_link(text);
            }
            cursor = raw_text_end(fragment, &tag);
        }
        found
    }
}

/// The tags this module owns, in the order crawlers want them: charset,
/// viewport, title, description, canonical, then Open Graph (type, url,
/// title, description, site name, locale, image) and the Twitter card.
/// After those come the two a document may bring itself, emitted only
/// when `existing` says it has not: the theme colour and the icon links.
///
/// The image tags name `og.jpg` with a `?v=<version>` query: X and Meta
/// cache an image by URL for days, so a republish that changes the picture
/// must change the URL too. The edge drops the query both when it serves
/// the file and when it keys its cache, so for up to `max-age` (300 s)
/// after a republish a warm POP can still answer the new URL with the
/// previous picture, and a crawler that fetches inside that window caches
/// the stale one under the new URL. Purging the edge copy by URL, or
/// waiting out `max-age` before warming, closes that window.
pub(super) fn head_block(meta: &PageMeta, existing: DocumentHead) -> String {
    let url = meta.url();
    let title = escape_html(meta.title.trim());
    let description = escape_html(meta.description.trim());
    let site_name = escape_html(&format!("{}.proxy.ing", meta.username));
    let image = meta
        .og_image
        .as_ref()
        .zip(meta.og_image_url())
        .map(|(image, image_url)| (image, escape_html(&image_url)));
    let mut block = String::new();
    block.push_str("<meta charset=\"utf-8\">\n");
    push_meta(
        &mut block,
        "name",
        "viewport",
        "width=device-width,initial-scale=1",
    );
    block.push_str(&format!("<title>{title}</title>\n"));
    push_meta(&mut block, "name", "description", &description);
    block.push_str(&format!("<link rel=\"canonical\" href=\"{url}\">\n"));
    push_meta(&mut block, "property", "og:type", "article");
    push_meta(&mut block, "property", "og:url", &url);
    push_meta(&mut block, "property", "og:title", &title);
    push_meta(&mut block, "property", "og:description", &description);
    push_meta(&mut block, "property", "og:site_name", &site_name);
    push_meta(&mut block, "property", "og:locale", "en_US");
    if let Some((image, image_url)) = &image {
        push_meta(&mut block, "property", "og:image", image_url);
        push_meta(&mut block, "property", "og:image:secure_url", image_url);
        push_meta(&mut block, "property", "og:image:type", image.mime);
        push_meta(
            &mut block,
            "property",
            "og:image:width",
            &image.width.to_string(),
        );
        push_meta(
            &mut block,
            "property",
            "og:image:height",
            &image.height.to_string(),
        );
        push_meta(&mut block, "property", "og:image:alt", &title);
        push_meta(&mut block, "name", "twitter:card", "summary_large_image");
    } else {
        push_meta(&mut block, "name", "twitter:card", "summary");
    }
    push_meta(&mut block, "name", "twitter:title", &title);
    push_meta(&mut block, "name", "twitter:description", &description);
    if let Some((_, image_url)) = &image {
        push_meta(&mut block, "name", "twitter:image", image_url);
        push_meta(&mut block, "name", "twitter:image:alt", &title);
    }
    if !existing.has_theme_color {
        push_meta(&mut block, "name", "theme-color", THEME_COLOR);
    }
    let icon = meta.icon.as_ref().zip(meta.icon_url());
    if let Some((icon, icon_url)) = icon.filter(|_| !existing.has_icon_link) {
        let icon_url = escape_html(&icon_url);
        let sizes = format!("{0}x{0}", icon.size);
        block.push_str(&format!(
            "<link rel=\"icon\" type=\"image/png\" sizes=\"{sizes}\" href=\"{icon_url}\">\n"
        ));
        block.push_str(&format!(
            "<link rel=\"apple-touch-icon\" sizes=\"{sizes}\" href=\"{icon_url}\">\n"
        ));
    }
    block
}

fn push_meta(block: &mut String, attribute: &str, key: &str, content: &str) {
    block.push_str(&format!(
        "<meta {attribute}=\"{key}\" content=\"{content}\">\n"
    ));
}

/// Names of the `<meta>` tags [`head_block`] owns, matched against either
/// `name=` or `property=`.
const OWNED_META_NAMES: &[&str] = &[
    "viewport",
    "description",
    "og:type",
    "og:url",
    "og:title",
    "og:description",
    "og:site_name",
    "og:locale",
    "og:image",
    "og:image:url",
    "og:image:secure_url",
    "og:image:type",
    "og:image:width",
    "og:image:height",
    "og:image:alt",
    "twitter:card",
    "twitter:title",
    "twitter:description",
    "twitter:image",
    "twitter:image:alt",
];

/// `rel` tokens of the `<link>` tags that name an icon. Never stripped:
/// their presence tells [`head_block`] to leave the document's icons alone.
const ICON_LINK_RELS: &[&str] = &["icon", "apple-touch-icon", "apple-touch-icon-precomposed"];

fn wrap_body_only(html: &str, meta: &PageMeta) -> String {
    let (hoisted, rest) = split_leading_head_elements(html);
    let hoisted = strip_owned_head_tags(&hoisted);
    let injected = head_block(meta, DocumentHead::scan(&hoisted));
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n{injected}{hoisted}</head>\n<body>\n{}\n</body>\n</html>\n",
        rest.trim_matches(|c: char| c == '\n' || c == '\r')
    )
}

fn inject_into_document(html: &str, meta: &PageMeta) -> String {
    if let Some(head_open) = find_tag(html, "head", 0) {
        let content_start = head_open.end;
        let content_end = find_closing_tag(html, "head", content_start).unwrap_or(html.len());
        let existing = strip_owned_head_tags(&html[content_start..content_end]);
        let injected = head_block(meta, DocumentHead::scan(&existing));
        let mut out = String::with_capacity(html.len() + injected.len());
        out.push_str(&html[..content_start]);
        out.push('\n');
        out.push_str(&injected);
        out.push_str(existing.trim_start_matches(['\n', '\r']));
        out.push_str(&html[content_end..]);
        return out;
    }
    // `<html>` without `<head>`: open one right after the html start tag.
    let injected = head_block(meta, DocumentHead::default());
    let html_open = find_tag(html, "html", 0).map(|tag| tag.end).unwrap_or(0);
    let mut out = String::with_capacity(html.len() + injected.len());
    out.push_str(&html[..html_open]);
    out.push_str("\n<head>\n");
    out.push_str(&injected);
    out.push_str("</head>");
    out.push_str(&html[html_open..]);
    out
}

/// Remove `<title>`, `<meta charset>`, `<link rel=canonical>` and every
/// owned `<meta name|property>` from a head fragment, keeping the rest.
/// Icon links and `theme-color` stay: they are the document's to keep.
fn strip_owned_head_tags(fragment: &str) -> String {
    let mut out = String::with_capacity(fragment.len());
    let mut cursor = 0;
    while let Some(tag) = next_tag(fragment, cursor) {
        let name = tag.name.to_ascii_lowercase();
        let remove_until = match name.as_str() {
            "title" => Some(find_closing_tag(fragment, "title", tag.end).unwrap_or(fragment.len())),
            "meta" if is_owned_meta(&fragment[tag.start..tag.end]) => Some(tag.end),
            "link" if is_owned_link(&fragment[tag.start..tag.end]) => Some(tag.end),
            _ => None,
        };
        match remove_until {
            Some(end) => {
                out.push_str(&fragment[cursor..tag.start]);
                // Swallow one trailing newline so removals do not leave gaps.
                let mut skip = end;
                if fragment[skip..].starts_with("\r\n") {
                    skip += 2;
                } else if fragment[skip..].starts_with('\n') {
                    skip += 1;
                }
                cursor = skip;
            }
            None => {
                // Raw-text elements are copied whole: a `<title>` or `<meta>`
                // spelled inside a script string is text, not a tag.
                let keep_until = raw_text_end(fragment, &tag);
                out.push_str(&fragment[cursor..keep_until]);
                cursor = keep_until;
            }
        }
    }
    out.push_str(&fragment[cursor..]);
    out
}

/// A `<link>` is owned when its `rel` carries `canonical`.
fn is_owned_link(tag: &str) -> bool {
    rel_has(tag, |token| token.eq_ignore_ascii_case("canonical"))
}

/// A `<link>` names an icon when a `rel` token is one of [`ICON_LINK_RELS`]
/// (`shortcut icon` counts: its tokens include `icon`).
fn is_icon_link(tag: &str) -> bool {
    rel_has(tag, |token| {
        ICON_LINK_RELS
            .iter()
            .any(|rel| token.eq_ignore_ascii_case(rel))
    })
}

fn rel_has(tag: &str, wanted: impl Fn(&str) -> bool) -> bool {
    attr_value(tag, "rel").is_some_and(|rel| rel.split_ascii_whitespace().any(wanted))
}

fn is_owned_meta(tag: &str) -> bool {
    if attr_value(tag, "charset").is_some() {
        return true;
    }
    let key = attr_value(tag, "name").or_else(|| attr_value(tag, "property"));
    key.is_some_and(|key| {
        let key = key.to_ascii_lowercase();
        OWNED_META_NAMES.contains(&key.as_str())
    })
}

/// Consume the run of head-only elements (`<title>`, `<style>`, `<link>`,
/// `<meta>`, `<script>`) and comments at the top of a body-only file. A
/// leading `<!doctype>` is dropped: the wrapper writes its own.
fn split_leading_head_elements(html: &str) -> (String, &str) {
    let mut cursor = 0;
    let mut hoisted = String::new();
    loop {
        let rest = &html[cursor..];
        let trimmed = rest.trim_start();
        let whitespace = rest.len() - trimmed.len();
        let start = cursor + whitespace;
        if trimmed.starts_with("<!--") {
            match trimmed.find("-->") {
                Some(end) => {
                    cursor = start + end + 3;
                    continue;
                }
                None => break,
            }
        }
        let Some(tag) = next_tag(html, start) else {
            break;
        };
        if tag.start != start {
            break;
        }
        if tag.name.starts_with('!') {
            cursor = tag.end;
            continue;
        }
        let name = tag.name.to_ascii_lowercase();
        let end = match name.as_str() {
            "title" | "style" | "script" => match find_closing_tag(html, &name, tag.end) {
                Some(end) => end,
                None => break,
            },
            "link" | "meta" => tag.end,
            _ => break,
        };
        hoisted.push_str(&html[start..end]);
        hoisted.push('\n');
        cursor = end;
    }
    (hoisted, &html[cursor..])
}

#[derive(Debug)]
pub(super) struct TagSpan {
    pub(super) name: String,
    pub(super) start: usize,
    pub(super) end: usize,
}

/// The next start tag at or after `from` (comments are skipped), with the
/// byte range of the whole tag.
pub(super) fn next_tag(html: &str, from: usize) -> Option<TagSpan> {
    let mut cursor = from;
    loop {
        let offset = html[cursor..].find('<')?;
        let start = cursor + offset;
        let after = &html[start + 1..];
        if after.starts_with("!--") {
            let close = after.find("-->").map(|end| start + 1 + end + 3)?;
            cursor = close;
            continue;
        }
        let name_len = after
            .bytes()
            .take_while(|byte| {
                byte.is_ascii_alphanumeric() || *byte == b'!' || *byte == b'-' || *byte == b':'
            })
            .count();
        if name_len == 0 || after.starts_with('/') {
            cursor = start + 1;
            continue;
        }
        let name = after[..name_len].to_string();
        let end = tag_end(html, start + 1 + name_len)?;
        return Some(TagSpan { name, start, end });
    }
}

/// Byte index just past the `>` closing a tag that starts at `from` (after
/// the tag name), honoring quoted attribute values.
fn tag_end(html: &str, from: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = from;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some(index + 1),
            None => {}
        }
        index += 1;
    }
    None
}

/// The first start tag named `name` (case-insensitive) at or after `from`.
/// The contents of `<script>` and `<style>` elements are text and are
/// stepped over, so a tag spelled inside a JavaScript string never matches.
pub(super) fn find_tag(html: &str, name: &str, from: usize) -> Option<TagSpan> {
    let mut cursor = from;
    while let Some(tag) = next_tag(html, cursor) {
        if tag.name.eq_ignore_ascii_case(name) {
            return Some(tag);
        }
        cursor = raw_text_end(html, &tag);
    }
    None
}

/// Where scanning resumes after `tag`: past the matching close tag for the
/// raw-text elements (`<script>`, `<style>`), else right after the tag.
pub(super) fn raw_text_end(html: &str, tag: &TagSpan) -> usize {
    if tag.name.eq_ignore_ascii_case("script") || tag.name.eq_ignore_ascii_case("style") {
        let name = tag.name.to_ascii_lowercase();
        find_closing_tag(html, &name, tag.end).unwrap_or(html.len())
    } else {
        tag.end
    }
}

/// Byte index just past `</name>` (case-insensitive) at or after `from`.
pub(super) fn find_closing_tag(html: &str, name: &str, from: usize) -> Option<usize> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("</{}", name.to_ascii_lowercase());
    let mut cursor = from;
    loop {
        let offset = lower[cursor..].find(&needle)?;
        let start = cursor + offset;
        let after = start + needle.len();
        let rest = &lower[after..];
        let ws = rest.len() - rest.trim_start().len();
        if rest[ws..].starts_with('>') {
            return Some(after + ws + 1);
        }
        cursor = after;
    }
}

/// The document's own `<title>` text, entities decoded and whitespace
/// collapsed. `None` when there is no title or it is blank.
pub(super) fn document_title(html: &str) -> Option<String> {
    let open = find_tag(html, "title", 0)?;
    let close = find_closing_tag(html, "title", open.end)?;
    let inner = &html[open.end..close];
    let text_end = inner.to_ascii_lowercase().rfind("</title")?;
    let title = collapse_whitespace(&unescape_html(&inner[..text_end]));
    (!title.is_empty()).then_some(title)
}

/// The document's own `<meta name="description">` content, entities
/// decoded and whitespace collapsed. Script and style bodies are text and
/// are stepped over.
pub(super) fn document_description(html: &str) -> Option<String> {
    let mut cursor = 0;
    while let Some(tag) = next_tag(html, cursor) {
        if tag.name.eq_ignore_ascii_case("meta") {
            let text = &html[tag.start..tag.end];
            let is_description = attr_value(text, "name")
                .is_some_and(|name| name.eq_ignore_ascii_case("description"));
            if is_description {
                let content = attr_value(text, "content").unwrap_or_default();
                let description = collapse_whitespace(&unescape_html(&content));
                return (!description.is_empty()).then_some(description);
            }
        }
        if tag.name.eq_ignore_ascii_case("body") {
            return None;
        }
        cursor = raw_text_end(html, &tag);
    }
    None
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode the named entities a title or description commonly carries and
/// numeric references; anything unrecognised is kept verbatim.
pub(super) fn unescape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(';').filter(|end| *end <= 12) else {
            out.push('&');
            rest = &after[1..];
            continue;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => entity
                .strip_prefix('#')
                .and_then(|number| {
                    if let Some(hex) = number.strip_prefix(['x', 'X']) {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        number.parse::<u32>().ok()
                    }
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Value of `attr` inside a start tag's text (`name="x"`, `name='x'`, or
/// bare `name=x`; case-insensitive attribute name). A valueless attribute
/// (`charset`) reads as empty.
pub(super) fn attr_value(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = attr.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search = 0;
    while let Some(offset) = lower[search..].find(&needle) {
        let start = search + offset;
        let end = start + needle.len();
        // Attributes are whitespace-separated; a match inside a quoted
        // value (`content="name=x"`) or another attribute's name is not one.
        let boundary_before = start > 0 && bytes[start - 1].is_ascii_whitespace();
        let boundary_after = end >= bytes.len()
            || bytes[end].is_ascii_whitespace()
            || bytes[end] == b'='
            || bytes[end] == b'>'
            || bytes[end] == b'/';
        if !boundary_before || !boundary_after {
            search = end;
            continue;
        }
        let mut index = end;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            return Some(String::new());
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            return Some(String::new());
        }
        let raw = tag.as_bytes();
        let value = match raw[index] {
            quote @ (b'"' | b'\'') => {
                let value_start = index + 1;
                let value_end = raw[value_start..]
                    .iter()
                    .position(|byte| *byte == quote)
                    .map(|len| value_start + len)
                    .unwrap_or(raw.len());
                &tag[value_start..value_end]
            }
            _ => {
                let value_end = raw[index..]
                    .iter()
                    .position(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/')
                    .map(|len| index + len)
                    .unwrap_or(raw.len());
                &tag[index..value_end]
            }
        };
        return Some(value.to_string());
    }
    None
}
