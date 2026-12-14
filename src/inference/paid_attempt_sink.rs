use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct PaidAttemptSink(Arc<Mutex<Vec<(String, String)>>>);

impl PaidAttemptSink {
    pub fn record(&self, request_id: &str, username: &str) {
        let mut attempts = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if !attempts.iter().any(|(id, _)| id == request_id) {
            attempts.push((request_id.to_owned(), username.to_ascii_lowercase()));
        }
    }

    pub fn drain(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|error| error.into_inner()))
    }
}
