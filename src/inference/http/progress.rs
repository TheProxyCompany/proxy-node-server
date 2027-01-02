//! Prompt progress chunks shared by streaming chat completions and completions.

use serde::Serialize;

use crate::inference::responses_wire::PromptProgressEvent;

/// The `prompt_progress` object carried on a streaming chunk.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct PromptProgressPayload {
    pub total: u32,
    pub cache: u32,
    pub processed: u32,
    pub time_ms: u64,
}

impl From<&PromptProgressEvent> for PromptProgressPayload {
    fn from(event: &PromptProgressEvent) -> Self {
        Self {
            total: event.total,
            cache: event.cache,
            processed: event.processed,
            time_ms: event.time_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChatProgressChunk {
    pub(crate) id: String,
    pub(crate) object: &'static str,
    pub(crate) created: i64,
    pub(crate) model: String,
    pub(crate) choices: Vec<super::chat::ChatCompletionChunkChoice>,
    pub(crate) prompt_progress: PromptProgressPayload,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CompletionProgressChoice {
    pub(crate) index: usize,
    pub(crate) text: String,
    pub(crate) finish_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CompletionProgressChunk {
    pub(crate) id: String,
    pub(crate) object: &'static str,
    pub(crate) created: i64,
    pub(crate) model: String,
    pub(crate) choices: Vec<CompletionProgressChoice>,
    pub(crate) prompt_progress: PromptProgressPayload,
}

/// A chat.completion.chunk carrying only prompt_progress.
pub(crate) fn chat_progress_event(
    completion_id: &str,
    created: i64,
    model: &str,
    event: &PromptProgressEvent,
) -> axum::response::sse::Event {
    let chunk = ChatProgressChunk {
        id: completion_id.to_string(),
        object: super::chat::CHAT_COMPLETION_CHUNK_OBJECT,
        created,
        model: model.to_string(),
        choices: vec![super::chat::ChatCompletionChunkChoice {
            index: 0,
            delta: super::chat::ChatMessageDelta {
                role: Some("assistant".to_string()),
                content: Some(String::new()),
                ..Default::default()
            },
            finish_reason: None,
            logprobs: None,
        }],
        prompt_progress: PromptProgressPayload::from(event),
    };
    super::sse_json_event("message", &chunk).expect("serialize prompt_progress chunk")
}

/// A text_completion chunk carrying only prompt_progress.
pub(crate) fn completion_progress_event(
    completion_id: &str,
    created: i64,
    model: &str,
    event: &PromptProgressEvent,
) -> axum::response::sse::Event {
    let chunk = CompletionProgressChunk {
        id: completion_id.to_string(),
        object: "text_completion",
        created,
        model: model.to_string(),
        choices: vec![CompletionProgressChoice {
            index: 0,
            text: String::new(),
            finish_reason: None,
        }],
        prompt_progress: PromptProgressPayload::from(event),
    };
    super::sse_json_event("message", &chunk).expect("serialize prompt_progress chunk")
}
