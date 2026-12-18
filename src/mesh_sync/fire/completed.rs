use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::unix_ms;

pub const COMPLETED_OPERATION_RETENTION_HOURS: i64 = 24;
const RETENTION_MS: u64 = COMPLETED_OPERATION_RETENTION_HOURS as u64 * 60 * 60 * 1000;

#[derive(Deserialize, Serialize)]
struct Operation {
    expires_at: u64,
    receipt: Option<Value>,
}

pub(super) struct CompletedOperations<'a> {
    root: &'a Path,
    key: String,
}

impl<'a> CompletedOperations<'a> {
    pub(super) fn new(root: &'a Path, sender: &str, operation: &str) -> Self {
        Self {
            root,
            key: format!("{sender}:{operation}"),
        }
    }

    fn access<T>(
        &self,
        edit: impl FnOnce(&mut HashMap<String, Operation>, u64) -> std::io::Result<(T, bool)>,
    ) -> std::io::Result<T> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join("party-fire-completed.lock"))?;
        lock.lock()?;
        let path = self.root.join("party-fire-completed.json");
        let mut entries: HashMap<String, Operation> = match File::open(&path) {
            Ok(file) => serde_json::from_reader(file)?,
            Err(error) if error.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(error) => return Err(error),
        };
        let now = unix_ms();
        entries.retain(|_, entry| entry.expires_at > now);
        let (result, changed) = edit(&mut entries, now)?;
        if changed {
            let temp = path.with_extension("tmp");
            let file = File::create(&temp)?;
            serde_json::to_writer(&file, &entries)?;
            file.sync_all()?;
            std::fs::rename(temp, path)?;
            File::open(self.root)?.sync_all()?;
        }
        Ok(result)
    }

    pub(super) fn receipt_or_reserve(&self, reserve: bool) -> std::io::Result<Option<Value>> {
        self.access(|entries, now| {
            if let Some(entry) = entries.get(&self.key) {
                let receipt = entry
                    .receipt
                    .clone()
                    .ok_or_else(|| Error::other("start already claimed; outcome unknown"))?;
                return Ok((Some(receipt), false));
            }
            if reserve {
                entries.insert(
                    self.key.clone(),
                    Operation {
                        expires_at: now + RETENTION_MS,
                        receipt: None,
                    },
                );
            }
            Ok((None, reserve))
        })
    }

    pub(super) fn complete(&self, receipt: &Value) -> std::io::Result<()> {
        self.access(|entries, now| {
            let entry = entries
                .get_mut(&self.key)
                .ok_or_else(|| Error::other("start reservation missing"))?;
            entry.expires_at = now + RETENTION_MS;
            entry.receipt = Some(receipt.clone());
            Ok(((), true))
        })
    }
}
