use tokio::io::AsyncWriteExt;
use tokio::process::ChildStdin;
use tokio::time::Instant;

use super::HostError;

struct PendingStdinLine {
    full_line: Vec<u8>,
    written: usize,
    abandoned: bool,
}

struct NormalizePending<'a>(&'a mut Option<PendingStdinLine>);

impl Drop for NormalizePending<'_> {
    fn drop(&mut self) {
        if self.0.as_ref().is_some_and(|pending| {
            pending.written == 0 || pending.written >= pending.full_line.len()
        }) {
            *self.0 = None;
        }
    }
}

enum PendingDrain {
    Complete,
    TimedOut { had_progress: bool },
    BrokenPipe { had_progress: bool },
}

/// Line-framed child `stdin` writer that retains any unwritten tail across
/// write timeouts or task cancellations so retries and control commands never
/// fuse partial JSONL frames onto the wire.
pub(super) struct StdinPipe {
    pipe: ChildStdin,
    pending: Option<PendingStdinLine>,
}

impl StdinPipe {
    pub(super) fn new(pipe: ChildStdin) -> Self {
        Self {
            pipe,
            pending: None,
        }
    }

    pub(super) async fn write_line(
        &mut self,
        bytes: Vec<u8>,
        deadline: Instant,
    ) -> Result<(), HostError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.pending.is_some() {
            let same_line = self
                .pending
                .as_ref()
                .is_some_and(|pending| !pending.abandoned && pending.full_line == bytes);
            if same_line {
                return match Self::drain_pending(&mut self.pipe, &mut self.pending, deadline).await
                {
                    PendingDrain::Complete => Ok(()),
                    PendingDrain::TimedOut { .. } | PendingDrain::BrokenPipe { .. } => {
                        Err(HostError::AcceptanceUnknown)
                    }
                };
            }
            if let Some(pending) = self.pending.as_mut()
                && !pending.abandoned
            {
                // Advance past any remaining UTF-8 continuation bytes so poisoning
                // a torn multi-byte character never emits invalid UTF-8 (which
                // terminates `BufRead::lines().map_while(Result::ok)` in
                // `proxy-harness`). Append `!\n` to terminate and invalidate the
                // torn prefix, including `written == len - 1` where `{...}` fit
                // in the pipe and only the final `\n` blocked.
                let mut cut = pending.written;
                while cut < pending.full_line.len()
                    && (pending.full_line[cut] & 0b1100_0000) == 0b1000_0000
                {
                    cut += 1;
                }
                pending.full_line.truncate(cut);
                pending.full_line.extend_from_slice(b"!\n");
                pending.abandoned = true;
            }
            match Self::drain_pending(&mut self.pipe, &mut self.pending, deadline).await {
                PendingDrain::Complete => {}
                PendingDrain::TimedOut { .. } | PendingDrain::BrokenPipe { .. } => {
                    return Err(HostError::Stopped);
                }
            }
        }

        self.pending = Some(PendingStdinLine {
            full_line: bytes,
            written: 0,
            abandoned: false,
        });
        match Self::drain_pending(&mut self.pipe, &mut self.pending, deadline).await {
            PendingDrain::Complete => Ok(()),
            PendingDrain::TimedOut { had_progress: true }
            | PendingDrain::BrokenPipe { had_progress: true } => Err(HostError::AcceptanceUnknown),
            PendingDrain::TimedOut {
                had_progress: false,
            }
            | PendingDrain::BrokenPipe {
                had_progress: false,
            } => Err(HostError::Stopped),
        }
    }

    async fn drain_pending(
        pipe: &mut ChildStdin,
        slot: &mut Option<PendingStdinLine>,
        deadline: Instant,
    ) -> PendingDrain {
        let _guard = NormalizePending(slot);
        let outcome = {
            let Some(pending) = _guard.0.as_mut() else {
                return PendingDrain::Complete;
            };
            tokio::time::timeout_at(deadline, async {
                while pending.written < pending.full_line.len() {
                    let count = pipe.write(&pending.full_line[pending.written..]).await?;
                    if count == 0 {
                        return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
                    }
                    pending.written += count;
                }
                pipe.flush().await
            })
            .await
        };
        match outcome {
            Ok(Ok(())) => {
                *_guard.0 = None;
                PendingDrain::Complete
            }
            Err(_elapsed) => {
                let had_progress = _guard.0.as_ref().is_some_and(|p| p.written > 0);
                PendingDrain::TimedOut { had_progress }
            }
            Ok(Err(_io_err)) => {
                let had_progress = _guard.0.as_ref().is_some_and(|p| p.written > 0);
                *_guard.0 = None;
                PendingDrain::BrokenPipe { had_progress }
            }
        }
    }
}
