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

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::StreamExt as _;
use sha2::Digest as _;
use tokio::io::AsyncWriteExt as _;

use super::publish::PublishedFile;
use super::replicate::{FetchError, FetchPlan, FetchReport};
use super::store::content_reference;

/// TCP connect budget per attempt.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the response headers.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest gap between two chunks of one response body before the attempt
/// counts as stalled and the next peer is tried.
pub const STALL_TIMEOUT: Duration = Duration::from_secs(30);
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
    let client = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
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
    let outcome = fetch_file_from(client, content_dir, file, &reference, peers).await;
    (reference, outcome)
}

async fn fetch_file_from(
    client: &reqwest::Client,
    content_dir: &Path,
    file: &PublishedFile,
    reference: &str,
    peers: &[String],
) -> Result<(u64, String), String> {
    let mut last_error = "no peers".to_string();
    for peer in peers {
        match fetch_from_peer(client, content_dir, file, reference, peer).await {
            Ok(()) => return Ok((file.bytes, peer.clone())),
            Err(reason) => {
                tracing::debug!(
                    target: "pages",
                    %peer,
                    %reference,
                    %reason,
                    "mesh pages: peer fetch failed; trying the next peer"
                );
                last_error = format!("{peer}: {reason}");
            }
        }
    }
    Err(last_error)
}

/// One attempt against one peer: headers within [`RESPONSE_TIMEOUT`], a
/// 200, a `content-length` (when sent) equal to the manifest's, then the
/// body streamed into a part file with no gap over [`STALL_TIMEOUT`],
/// aborted at the first byte past the declared size, kept only when the
/// length and sha256 both match.
async fn fetch_from_peer(
    client: &reqwest::Client,
    content_dir: &Path,
    file: &PublishedFile,
    reference: &str,
    peer: &str,
) -> Result<(), String> {
    let url = format!("{}/v1/content/{reference}", peer.trim_end_matches('/'));
    let response = tokio::time::timeout(RESPONSE_TIMEOUT, client.get(&url).send())
        .await
        .map_err(|_| "no response headers before the stall timeout".to_string())?
        .map_err(|error| error.to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", response.status()));
    }
    if let Some(length) = response.content_length()
        && length != file.bytes
    {
        return Err(format!(
            "content-length {length} but the manifest says {}",
            file.bytes
        ));
    }
    let mut part = PartFile::create(content_dir, reference).await?;
    let mut stream = response.bytes_stream();
    let mut hasher = sha2::Sha256::new();
    let mut received: u64 = 0;
    loop {
        let next = tokio::time::timeout(STALL_TIMEOUT, stream.next())
            .await
            .map_err(|_| format!("stalled after {received} bytes"))?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|error| format!("stream: {error}"))?;
        received += chunk.len() as u64;
        if received > file.bytes {
            return Err(format!(
                "peer sent more than the declared {} bytes; aborted",
                file.bytes
            ));
        }
        hasher.update(&chunk);
        part.write(&chunk).await?;
    }
    if received != file.bytes {
        return Err(format!("received {received} of {} bytes", file.bytes));
    }
    let actual = hex::encode(hasher.finalize());
    if actual != file.sha256 {
        tracing::warn!(
            target: "pages",
            %peer,
            %reference,
            expected = %file.sha256,
            %actual,
            "mesh pages: peer content mismatch; discarding"
        );
        return Err("sha256 mismatch".to_string());
    }
    part.commit(content_dir.join(reference)).await
}

/// `content/<ref>.part-<uuid>` while a fetch streams into it. Removed on
/// drop unless committed, so an abort, a peer failure or a cancelled task
/// (the driver's `JoinSet` going away) leaves no orphan behind.
struct PartFile {
    path: PathBuf,
    file: Option<tokio::fs::File>,
    committed: bool,
}

impl PartFile {
    async fn create(content_dir: &Path, reference: &str) -> Result<Self, String> {
        let path = content_dir.join(format!("{reference}.part-{}", uuid::Uuid::new_v4()));
        let file = tokio::fs::File::create(&path)
            .await
            .map_err(|error| format!("create {}: {error}", path.display()))?;
        Ok(Self {
            path,
            file: Some(file),
            committed: false,
        })
    }

    async fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        match self.file.as_mut() {
            Some(file) => file
                .write_all(chunk)
                .await
                .map_err(|error| format!("write {}: {error}", self.path.display())),
            None => Err("part file already closed".to_string()),
        }
    }

    /// Flush, close and rename into place as `target`.
    async fn commit(mut self, target: PathBuf) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .await
                .map_err(|error| format!("flush {}: {error}", self.path.display()))?;
        }
        tokio::fs::rename(&self.path, &target)
            .await
            .map_err(|error| format!("rename into {}: {error}", target.display()))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
