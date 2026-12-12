//! HTML to Markdown transform
//!
//! Converts HTML content to clean Markdown text. Useful for storing
//! readable versions of web pages.

use serde_json::json;

use super::fetch::FetchedContent;
use super::types::{ContentError, TransformOutput};

/// Convert HTML to Markdown
pub async fn transform(content: FetchedContent) -> Result<TransformOutput, ContentError> {
    // Validate input is HTML-like
    let is_html = content.extension == "html"
        || content.extension == "htm"
        || content
            .content_type
            .as_ref()
            .map(|ct| ct.contains("text/html"))
            .unwrap_or(false);

    if !is_html {
        return Err(ContentError::TransformFailed(format!(
            "Expected HTML input, got .{} (content-type: {:?})",
            content.extension, content.content_type
        )));
    }

    // Parse HTML as string
    let html = String::from_utf8(content.data)
        .map_err(|e| ContentError::TransformFailed(format!("Invalid UTF-8 in HTML: {}", e)))?;

    // Convert to markdown using html2text
    // Default width of 80 chars for readable output
    let markdown = html2text::from_read(html.as_bytes(), 80)
        .map_err(|e| ContentError::TransformFailed(format!("HTML parsing failed: {}", e)))?;

    // Clean up excessive whitespace
    let cleaned = clean_markdown(&markdown);
    let cleaned_len = cleaned.len();

    Ok(TransformOutput {
        data: cleaned.into_bytes(),
        extension: "md".to_string(),
        metadata: Some(json!({
            "source_extension": content.extension,
            "source": content.source,
            "original_size": html.len(),
            "transformed_size": cleaned_len,
        })),
    })
}

/// Clean up markdown output
fn clean_markdown(text: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();

    // Remove leading/trailing empty lines
    while lines.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }

    // Collapse multiple consecutive blank lines into one
    let mut result = String::new();
    let mut prev_blank = false;

    for line in lines {
        let is_blank = line.trim().is_empty();

        if is_blank {
            if !prev_blank {
                result.push('\n');
            }
            prev_blank = true;
        } else {
            result.push_str(line);
            result.push('\n');
            prev_blank = false;
        }
    }

    result.trim_end().to_string()
}
