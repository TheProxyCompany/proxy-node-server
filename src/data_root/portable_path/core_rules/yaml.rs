use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;

use super::{home_dir, is_left_boundary, is_right_standalone_boundary, trim_trailing_slashes};

fn yaml_frontmatter_end(text: &str) -> usize {
    let bom = if text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let Some(first_nl) = text[bom..].find('\n') else {
        return 0;
    };
    let first_line = text[bom..bom + first_nl].trim_end_matches('\r');
    if first_line.trim() != "---" {
        return 0;
    }
    let mut pos = bom + first_nl + 1;
    while pos < text.len() {
        let line_end = text[pos..].find('\n').map_or(text.len(), |rel| pos + rel);
        let line = text[pos..line_end].trim_end_matches('\r');
        if line.trim() == "---" {
            return pos;
        }
        pos = if line_end < text.len() {
            line_end + 1
        } else {
            text.len()
        };
    }
    0
}

/// Scan `yaml_text` with `unsafe_libyaml`'s real YAML 1.2 tokenizer and return the exact
/// UTF-8 byte spans `(start, end)` of every `YAML_PLAIN_SCALAR_STYLE` scalar whose entire
/// decoded value equals `home_str`. Those are the exact tokens that would become YAML `null`
/// (`~`) unless emitted as `'~'`.
fn plain_yaml_exact_home_spans(yaml_text: &str, home_str: &str) -> Vec<(usize, usize)> {
    use std::mem::MaybeUninit;
    use unsafe_libyaml::{
        YAML_NO_TOKEN, YAML_PLAIN_SCALAR_STYLE, YAML_SCALAR_TOKEN, YAML_STREAM_END_TOKEN,
        yaml_parser_delete, yaml_parser_initialize, yaml_parser_scan, yaml_parser_set_input_string,
        yaml_parser_t, yaml_token_delete, yaml_token_t,
    };

    let bom = if yaml_text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let slice = &yaml_text.as_bytes()[bom..];
    if slice.is_empty() {
        return Vec::new();
    }

    let mut spans = Vec::new();
    unsafe {
        let mut parser = MaybeUninit::<yaml_parser_t>::zeroed();
        let parser_ptr = parser.as_mut_ptr();
        if !yaml_parser_initialize(parser_ptr).ok {
            return spans;
        }
        yaml_parser_set_input_string(parser_ptr, slice.as_ptr(), slice.len() as u64);

        loop {
            let mut token = MaybeUninit::<yaml_token_t>::zeroed();
            let token_ptr = token.as_mut_ptr();
            if !yaml_parser_scan(parser_ptr, token_ptr).ok {
                yaml_token_delete(token_ptr);
                break;
            }
            let token_ref = &*token_ptr;
            let token_type = token_ref.type_;
            if token_type == YAML_SCALAR_TOKEN {
                let scalar = token_ref.data.scalar;
                if scalar.style == YAML_PLAIN_SCALAR_STYLE && !scalar.value.is_null() {
                    let decoded = std::slice::from_raw_parts(scalar.value, scalar.length as usize);
                    if decoded == home_str.as_bytes() {
                        let start = bom + token_ref.start_mark.index as usize;
                        let end = bom + token_ref.end_mark.index as usize;
                        if yaml_text.get(start..end) == Some(home_str) {
                            spans.push((start, end));
                        }
                    }
                }
            }
            yaml_token_delete(token_ptr);
            if token_type == YAML_STREAM_END_TOKEN || token_type == YAML_NO_TOKEN {
                break;
            }
        }
        yaml_parser_delete(parser_ptr);
    }
    spans.sort_unstable();
    spans.dedup();
    spans
}

pub(super) fn normalize_home_with_yaml_span<'a>(
    text: &'a str,
    home: Option<&Path>,
    yaml_end: usize,
) -> Cow<'a, str> {
    let Some(home_raw) = home.and_then(Path::to_str) else {
        return Cow::Borrowed(text);
    };
    let home_str = trim_trailing_slashes(home_raw.trim());
    if home_str.is_empty()
        || home_str == "/"
        || !home_str.starts_with('/')
        || !text.contains(home_str)
    {
        return Cow::Borrowed(text);
    }

    let plain_spans = if yaml_end > 0 {
        plain_yaml_exact_home_spans(&text[..yaml_end], home_str)
    } else {
        Vec::new()
    };

    let mut out: Option<String> = None;
    let mut copied_until = 0usize;
    let mut search_from = 0usize;

    while let Some(rel) = text[search_from..].find(home_str) {
        let start = search_from + rel;
        let end = start + home_str.len();
        let before = &text[..start];
        let rest = &text[end..];
        let is_subpath = rest.starts_with('/');
        let valid_right = is_subpath || is_right_standalone_boundary(rest);

        if is_left_boundary(before) && valid_right {
            let replacement = if !is_subpath && plain_spans.binary_search(&(start, end)).is_ok() {
                "'~'"
            } else if !is_subpath
                && text != home_str
                && !(['\'', '"']
                    .into_iter()
                    .any(|q| before.ends_with(q) && rest.starts_with(q)))
            {
                "~/"
            } else {
                "~"
            };
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + 8));
            buf.push_str(&text[copied_until..start]);
            buf.push_str(replacement);
            copied_until = end;
            search_from = end;
        } else {
            search_from = start + 1;
            while search_from < text.len() && !text.is_char_boundary(search_from) {
                search_from += 1;
            }
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[copied_until..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

/// Normalize `$HOME` in an authored portable file using pure source-preserving token
/// replacement: every comment, blank line, block scalar, anchor/alias, multi-line plain
/// scalar, and Markdown code indent outside matched `$HOME` tokens stays byte-for-byte
/// untouched, while standalone `YAML_PLAIN_SCALAR_STYLE` scalars equal to `$HOME` are
/// emitted as `'~'` so they never parse as YAML `null`.
pub fn normalize_portable_file_content<'a>(path: &Path, text: &'a str) -> Cow<'a, str> {
    normalize_portable_file_content_with(path, text, home_dir().as_deref())
}

pub fn normalize_portable_file_content_with<'a>(
    path: &Path,
    text: &'a str,
    home: Option<&Path>,
) -> Cow<'a, str> {
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or("");
    let yaml_end = match ext {
        "yaml" | "yml" => text.len(),
        "md" => yaml_frontmatter_end(text),
        _ => 0,
    };
    normalize_home_with_yaml_span(text, home, yaml_end)
}
