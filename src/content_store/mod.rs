//! Content-addressed blob storage (`~/Proxy/content/`), peer fetch, and transforms.

pub mod fetch;
pub mod hash;
pub mod markdown;
pub mod none;
pub mod storage;
pub mod types;

pub use crate::image::normalize_image;
pub use fetch::{FetchedContent, fetch};
pub use storage::{
    MAX_CONTENT_BLOB_BYTES, attachment_extension, attachment_reference, compute_hash, content_dir,
    delete, effective_attachment_extension, ensure_blob, exists, extract_extension, get_path, list,
    local_content_miss_count, normalized_extension, parse_content_ref, peer_fetch_counters, read,
    read_bounded_regular_file, read_bounded_response_bytes, read_or_fetch, size,
    store_attachment_bytes, store_bytes,
};
pub use types::{ContentError, ContentInput, ContentRef, Transform, TransformOutput};
