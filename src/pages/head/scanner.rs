#[derive(Debug)]
pub(crate) struct TagSpan {
    pub(crate) name: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// The next start tag at or after `from` (comments are skipped), with the
/// byte range of the whole tag.
pub(crate) fn next_tag(html: &str, from: usize) -> Option<TagSpan> {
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
pub(crate) fn find_tag(html: &str, name: &str, from: usize) -> Option<TagSpan> {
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
pub(crate) fn raw_text_end(html: &str, tag: &TagSpan) -> usize {
    if tag.name.eq_ignore_ascii_case("script") || tag.name.eq_ignore_ascii_case("style") {
        let name = tag.name.to_ascii_lowercase();
        find_closing_tag(html, &name, tag.end).unwrap_or(html.len())
    } else {
        tag.end
    }
}

/// Byte index just past `</name>` (case-insensitive) at or after `from`.
pub(crate) fn find_closing_tag(html: &str, name: &str, from: usize) -> Option<usize> {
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
pub(crate) fn document_title(html: &str) -> Option<String> {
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
pub(crate) fn document_description(html: &str) -> Option<String> {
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
pub(crate) fn unescape_html(text: &str) -> String {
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
pub(crate) fn attr_value(tag: &str, attr: &str) -> Option<String> {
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
