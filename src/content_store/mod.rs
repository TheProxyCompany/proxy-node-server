//! Content-addressed blob storage (`~/Proxy/content/`), peer fetch, and transforms.

pub mod fetch;
pub mod hash;
pub mod markdown;
pub mod none;
pub mod storage;
pub mod types;

pub use fetch::{FetchedContent, fetch};
pub use storage::{
    attachment_extension, attachment_reference, compute_hash, content_dir, delete, exists,
    extract_extension, get_path, list, local_content_miss_count, peer_fetch_counters, read,
    read_or_fetch, size, store_attachment_bytes, store_bytes,
};
pub use types::{ContentError, ContentInput, ContentRef, Transform, TransformOutput};
