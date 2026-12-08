//! Pure-Rust Open-Responses wire types shared across `/inference/v1/*`, cloud
//! providers, and `.proxy.ing` mesh SSE inference (zero C++ / Metal link).

pub mod events;
pub mod input;
mod output;

pub use events::*;
pub use input::*;

pub fn reasoning_item_text(reasoning: &OutputReasoning) -> String {
    let joined = |texts: Vec<&str>| {
        texts
            .into_iter()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n")
    };
    let content = joined(reasoning.content.iter().map(|c| c.text.as_str()).collect());
    if !content.is_empty() {
        return content;
    }
    joined(reasoning.summary.iter().map(|s| s.text.as_str()).collect())
}
