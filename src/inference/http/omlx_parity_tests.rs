//! End-to-end Axum router tests for the oMLX parity HTTP surface: tokenize
//! endpoints, prompt_too_large envelopes, and prompt_progress SSE chunks.

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::tokenize::{TokenizeInput, TokenizeResponse};
use super::{
    BackendError, InferenceHttpBackend, InferenceHttpState, ListedModel, ModelResolution,
    ModelStatusPayload, ReadyModel, router,
};
use crate::inference::responses_wire::{
    OutputStatus, OutputTextDeltaEvent, PromptProgressEvent, ResponseCompletedEvent, ResponseEvent,
    ResponseSnapshot,
};
use crate::inference::{ApiFormat, InferenceRequest, InferenceStream, ModelId, ResponseObject};

#[derive(Clone)]
enum StreamMode {
    Events(Vec<ResponseEvent>),
    Error(BackendError),
}

struct StubBackend {
    model: ModelId,
    stream_mode: StreamMode,
    tokenize_response: TokenizeResponse,
    detokenize_prompt: String,
    requests: Mutex<Vec<InferenceRequest>>,
}

#[async_trait::async_trait]
impl InferenceHttpBackend for StubBackend {
    async fn resolve_model(
        &self,
        requested_model: &str,
        _default_api_format: ApiFormat,
    ) -> Result<ModelResolution, BackendError> {
        Ok(ModelResolution::Ready(ReadyModel {
            requested_id: requested_model.to_string(),
            model: self.model.clone(),
        }))
    }

    async fn complete(&self, _request: InferenceRequest) -> Result<ResponseObject, BackendError> {
        match &self.stream_mode {
            StreamMode::Error(error) => Err(error.clone()),
            StreamMode::Events(_) => Err(BackendError::Internal(
                "complete is not used by these tests".into(),
            )),
        }
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, BackendError> {
        self.requests.lock().unwrap().push(request);
        match &self.stream_mode {
            StreamMode::Error(error) => Err(error.clone()),
            StreamMode::Events(events) => {
                let (tx, rx) = tokio::sync::mpsc::channel(64);
                for event in events {
                    tx.send(event.clone()).await.expect("send test event");
                }
                drop(tx);
                Ok(InferenceStream::from_local(rx))
            }
        }
    }

    async fn embed_batch(
        &self,
        _model: &ReadyModel,
        _inputs: Vec<String>,
    ) -> Result<Vec<Vec<f32>>, BackendError> {
        Err(BackendError::Internal(
            "embed is not used by these tests".into(),
        ))
    }

    async fn model_status(&self, model_id: &str) -> Result<ModelStatusPayload, BackendError> {
        Ok(ModelStatusPayload {
            model_id: model_id.to_string(),
            state: "ready".to_string(),
            error: None,
            progress: None,
        })
    }

    async fn list_models(&self) -> Result<Vec<ListedModel>, BackendError> {
        Ok(Vec::new())
    }

    async fn tokenize(
        &self,
        _model: &ReadyModel,
        _input: TokenizeInput,
    ) -> Result<TokenizeResponse, BackendError> {
        Ok(self.tokenize_response.clone())
    }

    async fn detokenize(
        &self,
        _model: &ReadyModel,
        tokens: Vec<i64>,
    ) -> Result<String, BackendError> {
        if tokens == [3, 4] {
            Ok(self.detokenize_prompt.clone())
        } else {
            Err(BackendError::InvalidRequest(format!(
                "Token id {} is out of vocabulary (size 13).",
                tokens[0]
            )))
        }
    }
}

fn backend() -> Arc<StubBackend> {
    Arc::new(StubBackend {
        model: ModelId::orchard("tiny"),
        stream_mode: StreamMode::Events(Vec::new()),
        tokenize_response: TokenizeResponse {
            count: 3,
            max_model_len: Some(16),
            tokens: vec![1, 3, 4],
            token_strs: None,
        },
        detokenize_prompt: "hello world".to_string(),
        requests: Mutex::new(Vec::new()),
    })
}

fn app_with(backend: Arc<StubBackend>) -> axum::Router {
    router(Arc::new(InferenceHttpState::new(backend)))
}

async fn post_json(app: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn post_sse(app: &axum::Router, uri: &str, body: Value) -> (StatusCode, Vec<Value>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let payloads = text
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|data| *data != "[DONE]")
        .map(|data| serde_json::from_str(data).expect("SSE data is JSON"))
        .collect();
    (status, payloads)
}

fn progress(sequence_number: u64, processed: u32, cache: u32, time_ms: u64) -> ResponseEvent {
    ResponseEvent::PromptProgress(PromptProgressEvent {
        sequence_number,
        prompt_index: 0,
        total: 10,
        cache,
        processed,
        time_ms,
    })
}

fn text_delta(sequence_number: u64, delta: &str) -> ResponseEvent {
    ResponseEvent::OutputTextDelta(OutputTextDeltaEvent {
        sequence_number,
        item_id: "msg_1".to_string(),
        output_index: 0,
        content_index: 0,
        delta: delta.to_string(),
        logprobs: Vec::new(),
    })
}

fn completed(sequence_number: u64) -> ResponseEvent {
    ResponseEvent::ResponseCompleted(ResponseCompletedEvent {
        sequence_number,
        response: ResponseSnapshot {
            id: "resp_1".to_string(),
            object: "response".to_string(),
            created_at: 0,
            completed_at: Some(1),
            status: OutputStatus::Completed,
            incomplete_details: None,
            model: "tiny".to_string(),
            output: Vec::new(),
            usage: None,
            stop_token_id: None,
            stop_token: None,
            generation: None,
        },
    })
}

fn backend_with_events(events: Vec<ResponseEvent>) -> Arc<StubBackend> {
    Arc::new(StubBackend {
        stream_mode: StreamMode::Events(events),
        ..match Arc::try_unwrap(backend()) {
            Ok(backend) => backend,
            Err(_) => unreachable!("fresh backend"),
        }
    })
}

fn backend_with_stream_error(error: BackendError) -> Arc<StubBackend> {
    Arc::new(StubBackend {
        stream_mode: StreamMode::Error(error),
        ..match Arc::try_unwrap(backend()) {
            Ok(backend) => backend,
            Err(_) => unreachable!("fresh backend"),
        }
    })
}

#[tokio::test]
async fn tokenize_routes_require_model_and_one_input_shape() {
    let app = app_with(backend());
    for uri in ["/tokenize", "/v1/tokenize"] {
        let (status, body) = post_json(&app, uri, json!({"prompt": "hello"})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, json!({"detail": "`model` is required."}));

        let (status, body) = post_json(&app, uri, json!({"model": "tiny"})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            body,
            json!({"detail": "Provide exactly one of `prompt` or `messages`."})
        );

        let (status, _) = post_json(
            &app,
            uri,
            json!({"model": "tiny", "prompt": "hello", "messages": []}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, body) = post_json(
            &app,
            uri,
            json!({
                "model": "tiny",
                "messages": [{"role": "user", "content": "hello"}],
                "continue_final_message": true,
                "add_generation_prompt": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            body,
            json!({"detail": "Cannot set both `continue_final_message` and `add_generation_prompt` to True."})
        );
    }
}

#[tokio::test]
async fn tokenize_routes_reject_templates_and_media_parts() {
    let app = app_with(backend());
    for uri in ["/tokenize", "/v1/tokenize"] {
        let (status, body) = post_json(
            &app,
            uri,
            json!({"model": "tiny", "prompt": "hello", "chat_template": "{{ x }}"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"detail": "Per-request chat_template is not supported; the model's chat template is always used."})
        );

        let (status, body) = post_json(
            &app,
            uri,
            json!({"model": "tiny", "prompt": "hello", "chat_template_kwargs": {"enable_thinking": false}}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"detail": "chat_template_kwargs is not supported; the model's formatter profile owns the chat template."})
        );

        let (status, body) = post_json(
            &app,
            uri,
            json!({
                "model": "tiny",
                "messages": [{"role": "user", "content": [
                    {"type": "text", "text": "look"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA=="}}
                ]}]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"detail": "Content part type 'image_url' is not supported by /tokenize; only text content can be tokenized."})
        );
    }
}

#[tokio::test]
async fn tokenize_and_detokenize_answer_with_backend_payloads() {
    let app = app_with(backend());
    for uri in ["/tokenize", "/v1/tokenize"] {
        let (status, body) =
            post_json(&app, uri, json!({"model": "tiny", "prompt": "hello world"})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({"count": 3, "max_model_len": 16, "tokens": [1, 3, 4], "token_strs": null})
        );
    }

    for uri in ["/detokenize", "/v1/detokenize"] {
        let (status, body) = post_json(&app, uri, json!({"tokens": [3, 4]})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, json!({"detail": "`model` is required."}));

        let (status, body) = post_json(&app, uri, json!({"model": "tiny", "tokens": [3, 4]})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"prompt": "hello world"}));

        let (status, body) = post_json(&app, uri, json!({"model": "tiny", "tokens": [99]})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"detail": "Token id 99 is out of vocabulary (size 13)."})
        );
    }
}

#[tokio::test]
async fn prompt_too_large_returns_openai_error_before_submission() {
    let error = BackendError::PromptTooLarge {
        prompt_tokens: 12,
        limit_tokens: 4,
    };
    let expected = json!({
        "error": {
            "message": "The prompt is too large for this model: 12 tokens exceeds the memory guard limit of 4 tokens. Shorten the prompt or raise ORCHARD_PROMPT_LIMIT_TOKENS.",
            "type": "invalid_request_error",
            "param": null,
            "code": "prompt_too_large",
            "prompt_tokens": 12,
            "limit_tokens": 4
        }
    });

    let chat = app_with(backend_with_stream_error(error.clone()));
    for stream in [false, true] {
        let (status, body) = post_json(
            &chat,
            "/v1/chat/completions",
            json!({"model": "tiny", "messages": [{"role": "user", "content": "hi"}], "stream": stream}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, expected);
    }

    let completions = app_with(backend_with_stream_error(error));
    for stream in [false, true] {
        let (status, body) = post_json(
            &completions,
            "/v1/completions",
            json!({"model": "tiny", "prompt": "hi", "stream": stream}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn chat_stream_emits_prompt_progress_chunks_when_requested() {
    let backend = backend_with_events(vec![
        progress(1, 0, 0, 0),
        progress(2, 4, 2, 5),
        progress(3, 10, 2, 9),
        text_delta(4, "Hi"),
        completed(5),
    ]);
    let app = app_with(Arc::clone(&backend));
    let (status, payloads) = post_sse(
        &app,
        "/v1/chat/completions",
        json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true,
            "return_progress": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let progress_chunks: Vec<&Value> = payloads
        .iter()
        .filter(|payload| payload.get("prompt_progress").is_some())
        .collect();
    assert_eq!(progress_chunks.len(), 3);
    let first = progress_chunks[0];
    assert_eq!(first["object"], "chat.completion.chunk");
    assert_eq!(first["model"], "tiny");
    assert_eq!(first["choices"][0]["index"], 0);
    assert_eq!(first["choices"][0]["delta"]["role"], "assistant");
    assert_eq!(first["choices"][0]["delta"]["content"], "");
    assert!(first["choices"][0]["finish_reason"].is_null());
    assert_eq!(
        first["prompt_progress"],
        json!({"total": 10, "cache": 0, "processed": 0, "time_ms": 0})
    );
    assert_eq!(
        progress_chunks[1]["prompt_progress"],
        json!({"total": 10, "cache": 2, "processed": 4, "time_ms": 5})
    );
    assert_eq!(
        progress_chunks[2]["prompt_progress"],
        json!({"total": 10, "cache": 2, "processed": 10, "time_ms": 9})
    );
    assert!(
        payloads
            .iter()
            .any(|p| p["choices"][0]["delta"]["content"] == "Hi")
    );
    {
        let requests = backend.requests.lock().unwrap();
        assert_eq!(requests[0].return_progress, Some(true));
    }
}

#[tokio::test]
async fn completions_stream_emits_text_completion_chunks_and_progress() {
    let events = vec![
        progress(1, 0, 0, 0),
        progress(2, 10, 0, 7),
        text_delta(3, "Hi"),
        completed(4),
    ];
    let backend = backend_with_events(events.clone());
    let app = app_with(Arc::clone(&backend));
    let (status, payloads) = post_sse(
        &app,
        "/v1/completions",
        json!({
            "model": "tiny",
            "prompt": "hello",
            "max_completion_tokens": 8,
            "stream": true,
            "return_progress": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let objects: Vec<&str> = payloads
        .iter()
        .filter_map(|payload| payload["object"].as_str())
        .collect();
    assert!(objects.iter().all(|object| *object == "text_completion"));
    let progress_chunks: Vec<&Value> = payloads
        .iter()
        .filter(|payload| payload.get("prompt_progress").is_some())
        .collect();
    assert_eq!(progress_chunks.len(), 2);
    assert_eq!(
        progress_chunks[0]["choices"],
        json!([{"index": 0, "text": "", "finish_reason": null}])
    );
    assert_eq!(
        progress_chunks[0]["prompt_progress"],
        json!({"total": 10, "cache": 0, "processed": 0, "time_ms": 0})
    );
    assert_eq!(
        progress_chunks[1]["prompt_progress"],
        json!({"total": 10, "cache": 0, "processed": 10, "time_ms": 7})
    );
    let text_chunks: Vec<&Value> = payloads
        .iter()
        .filter(|payload| payload["choices"][0]["text"] == "Hi")
        .collect();
    assert_eq!(text_chunks.len(), 1);
    assert!(text_chunks[0]["choices"][0]["finish_reason"].is_null());
    let finish = payloads.last().expect("finish chunk");
    assert_eq!(finish["choices"][0]["finish_reason"], "stop");
    assert_eq!(finish["choices"][0]["text"], "");
    {
        let requests = backend.requests.lock().unwrap();
        assert_eq!(requests[0].return_progress, Some(true));
    }

    let quiet_backend = backend_with_events(events);
    let quiet_app = app_with(quiet_backend);
    let (status, payloads) = post_sse(
        &quiet_app,
        "/v1/completions",
        json!({"model": "tiny", "prompt": "hello", "stream": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        payloads
            .iter()
            .all(|payload| payload.get("prompt_progress").is_none())
    );
}
