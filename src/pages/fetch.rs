//! The streaming, sha-verified fetcher a replica lands bundle files with:
//! `GET {peer}/v1/content/<sha>.<ext>` from the admitted peer links (the
//! manifest's origin first), hashed while written to
//! `content/<ref>.part-<uuid>`, renamed into place only when the length and
//! sha256 both match. Timeouts are per attempt and stall-based -- the time
//! to response headers and the longest gap between two chunks -- never a
//! total budget, so a large file over a slow relayed link still lands as
//! long as bytes keep flowing. A peer that sends more than the declared
//! size is cut off at the first byte past it. Files that land stay landed:
//! the planner asks only for what is still missing next time.
//!
//! Only the client side streams: the serving Mac reads the whole file into
//! memory for `serve_content` (16 MiB at most per bundle file).

use std::path::Path;

use futures::StreamExt as _;

use super::publish::PublishedFile;
use super::replicate::{FetchError, FetchPlan, FetchReport};
use super::store::content_reference;
pub use crate::content_store::fetch::{CONNECT_TIMEOUT, RESPONSE_TIMEOUT, STALL_TIMEOUT};

/// Files in flight at once for one bundle.
pub const CONCURRENCY: usize = 4;

/// One file's fetch: its content reference, and either the bytes landed
/// with the peer that served them or the last peer's failure.
type FileOutcome = (String, Result<(u64, String), String>);

/// Fetch every file of `plan` into `<data_dir>/content/`, trying `peers` in
/// order per file. `Ok` when every file landed; `Err` names the files that
/// failed on every peer (the ones that landed are kept).
pub async fn fetch_bundle(
    data_dir: &Path,
    plan: &FetchPlan,
    peers: &[String],
) -> Result<FetchReport, FetchError> {
    if plan.files.is_empty() {
        return Ok(FetchReport::default());
    }
    let fail = |reason: String| FetchError {
        slug: plan.slug.clone(),
        reason,
    };
    if peers.is_empty() {
        return Err(fail("no peer link to fetch from".to_string()));
    }
    // No redirects: a peer answers 200 with the bytes or it is the next
    // peer's turn; it never gets to point the fetcher at another host.
    let client = crate::content_store::fetch::peer_client()
        .map_err(|error| fail(format!("http client: {error}")))?;
    let content_dir = data_dir.join("content");
    tokio::fs::create_dir_all(&content_dir)
        .await
        .map_err(|error| fail(format!("{}: {error}", content_dir.display())))?;

    let jobs: Vec<_> = plan
        .files
        .iter()
        .map(|file| fetch_file(&client, &content_dir, file, peers))
        .collect();
    let outcomes: Vec<FileOutcome> = futures::stream::iter(jobs)
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;

    let mut report = FetchReport::default();
    let mut failures = Vec::new();
    for (reference, outcome) in outcomes {
        match outcome {
            Ok((bytes, peer)) => {
                report.fetched.push(reference);
                report.bytes += bytes;
                report.peer = Some(peer);
            }
            Err(reason) => failures.push(format!("{reference}: {reason}")),
        }
    }
    report.fetched.sort();
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(fail(format!(
            "{} of {} files failed ({} landed): {}",
            failures.len(),
            plan.files.len(),
            report.fetched.len(),
            failures.join("; ")
        )))
    }
}

/// One file from the first peer that serves it intact. Returns the
/// content reference with the bytes landed and the peer that served them,
/// or the last peer's failure.
async fn fetch_file(
    client: &reqwest::Client,
    content_dir: &Path,
    file: &PublishedFile,
    peers: &[String],
) -> FileOutcome {
    let reference = content_reference(file);
    let outcome = crate::content_store::fetch::fetch_blob(
        client,
        content_dir,
        &reference,
        Some(file.bytes),
        peers,
    )
    .await;
    (reference, outcome)
}
