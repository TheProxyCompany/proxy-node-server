//! Preserve original bytes except for native HEIF attachments.

use super::fetch::FetchedContent;
use super::types::{ContentError, TransformOutput};

pub async fn transform(content: FetchedContent) -> Result<TransformOutput, ContentError> {
    let (data, extension) = match super::normalize_image(
        &content.data,
        &content.extension,
        content.content_type.as_deref().unwrap_or_default(),
    )
    .map_err(ContentError::TransformFailed)?
    {
        Some((bytes, ext, _)) => (bytes, ext.to_owned()),
        None => (content.data, content.extension),
    };
    Ok(TransformOutput {
        data,
        extension,
        metadata: None,
    })
}
