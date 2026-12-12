//! Typed results from the shared Orchard vision client.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::InferenceError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisionDescription {
    pub caption: String,
    pub model_id: String,
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
    pub elapsed_ms: f64,
    pub first_token_ms: Option<f64>,
}

/// Coordinates relative to the exact image submitted to the model.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VisionPoint {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisionPoints {
    pub model_id: String,
    pub points: Vec<VisionPoint>,
    pub elapsed_ms: f64,
}

impl VisionPoints {
    pub fn checked(
        model_id: &str,
        points: impl IntoIterator<Item = (f64, f64)>,
        elapsed_ms: f64,
    ) -> Result<Self, InferenceError> {
        let points = points
            .into_iter()
            .map(|(x, y)| {
                if !x.is_finite()
                    || !y.is_finite()
                    || !(0.0..=1.0).contains(&x)
                    || !(0.0..=1.0).contains(&y)
                {
                    return Err(InferenceError::Internal(
                        "Vision model returned an invalid normalized point".into(),
                    ));
                }
                Ok(VisionPoint { x, y })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            model_id: model_id.to_owned(),
            points,
            elapsed_ms,
        })
    }
}

pub fn image_data_url(image: &[u8], mime: &str) -> Result<String, InferenceError> {
    if image.is_empty() {
        return Err(InferenceError::InvalidRequest("Image is empty".into()));
    }
    if !matches!(mime, "image/png" | "image/jpeg" | "image/webp") {
        return Err(InferenceError::InvalidRequest(format!(
            "Unsupported vision image MIME type: {mime}"
        )));
    }
    Ok(format!("data:{mime};base64,{}", STANDARD.encode(image)))
}
