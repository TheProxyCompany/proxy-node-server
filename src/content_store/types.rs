//! Content-addressed blob storage types (`~/Proxy/content/`).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentRef {
    pub hash: String,
    pub extension: String,
    pub uri: String,
    #[serde(skip)]
    pub path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub enum ContentInput {
    Path(String),
    Url(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    #[default]
    None,
    Markdown,
    Transcript,
    Caption,
    PdfText,
    Ocr,
}

impl Transform {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "none" | "" => Some(Self::None),
            "markdown" | "md" => Some(Self::Markdown),
            "transcript" => Some(Self::Transcript),
            "caption" => Some(Self::Caption),
            "pdf_text" | "pdf" => Some(Self::PdfText),
            "ocr" => Some(Self::Ocr),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransformOutput {
    pub data: Vec<u8>,
    pub extension: String,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    #[error("File not found: {0}")]
    FileNotFound(String),
    #[error("Content not found: {0}")]
    ContentNotFound(String),
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("Fetch failed: {0}")]
    FetchFailed(String),
    #[error("Transform failed: {0}")]
    TransformFailed(String),
    #[error("Transform not available: {0}")]
    TransformNotAvailable(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}
