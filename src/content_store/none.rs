//! Passthrough transform
//!
//! Stores content as-is without any transformation.

use super::fetch::FetchedContent;
use super::types::{ContentError, TransformOutput};

/// Passthrough - no transformation
pub async fn transform(content: FetchedContent) -> Result<TransformOutput, ContentError> {
    Ok(TransformOutput {
        data: content.data,
        extension: content.extension,
        metadata: None,
    })
}
