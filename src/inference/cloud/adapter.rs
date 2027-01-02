#![allow(unused_imports)]
use super::*;

#[path = "adapter_finalize.rs"]
mod finalize;

pub struct ResponseEventAdapter {
    metadata: InferenceStreamMetadataHandle,
    response_id: String,
    model: String,
    created_at: i64,
    completed_at: Option<i64>,
    sequence_number: u64,
    status: OutputStatus,
    incomplete_details: Option<IncompleteDetails>,
    usage: Option<ResponseUsage>,
    next_output_index: u32,
    message: Option<MessageState>,
    reasoning: Option<ReasoningState>,
    previous_reasoning: Vec<ReasoningState>,
    tool_calls: BTreeMap<String, ToolCallState>,
    terminal_emitted: bool,
}

impl ResponseEventAdapter {
    fn new(model: impl Into<String>, metadata: InferenceStreamMetadataHandle) -> Self {
        Self {
            metadata,
            response_id: generate_id("resp_"),
            model: model.into(),
            created_at: Utc::now().timestamp(),
            completed_at: None,
            sequence_number: 0,
            status: OutputStatus::InProgress,
            incomplete_details: None,
            usage: None,
            next_output_index: 0,
            message: None,
            reasoning: None,
            previous_reasoning: Vec::new(),
            tool_calls: BTreeMap::new(),
            terminal_emitted: false,
        }
    }

    pub fn start_events(&mut self) -> Vec<ResponseEvent> {
        vec![
            ResponseEvent::ResponseCreated(ResponseCreatedEvent {
                sequence_number: self.next_sequence_number(),
                response: self.snapshot(),
            }),
            ResponseEvent::ResponseInProgress(ResponseInProgressEvent {
                sequence_number: self.next_sequence_number(),
                response: self.snapshot(),
            }),
        ]
    }

    pub fn ingest(&mut self, chunk: ProviderChunk) -> Vec<ResponseEvent> {
        if self.terminal_emitted {
            return Vec::new();
        }

        match chunk {
            ProviderChunk::Started => Vec::new(),
            ProviderChunk::Usage(usage) => {
                self.set_usage(usage);
                Vec::new()
            }
            ProviderChunk::TextDelta(text) => self.on_text_delta(text),
            ProviderChunk::ReasoningDelta(text) => self.on_reasoning_delta(text),
            ProviderChunk::ReasoningStart(metadata) => self.start_reasoning(Some(metadata)),
            ProviderChunk::ReasoningMetadata(metadata) => {
                if let Some(reasoning) = self.reasoning.as_mut() {
                    reasoning.provider_metadata = Some(metadata);
                    Vec::new()
                } else {
                    self.start_reasoning(Some(metadata))
                }
            }
            ProviderChunk::ReasoningEnd => self.finalize_reasoning(),
            ProviderChunk::ToolCallStart { id, name, metadata } => {
                self.on_tool_call_start(id, name, metadata)
            }
            ProviderChunk::ToolCallDelta { id, input_json } => {
                self.on_tool_call_delta(id, input_json)
            }
            ProviderChunk::ToolCallEnd { id } => self.on_tool_call_end(id),
            ProviderChunk::Done {
                usage,
                finish_reason,
            } => self.on_done(usage, finish_reason),
            ProviderChunk::Error {
                error_type,
                message,
            } => {
                self.on_error_with_type(error_type.as_deref().unwrap_or("inference_error"), message)
            }
        }
    }

    pub fn is_terminal(&self) -> bool {
        self.terminal_emitted
    }

    fn on_text_delta(&mut self, text: String) -> Vec<ResponseEvent> {
        if text.is_empty() {
            return Vec::new();
        }

        let mut events = Vec::new();
        if self.message.is_none() {
            let output_index = self.next_output_index;
            self.next_output_index += 1;
            let state = MessageState {
                output_index,
                item_id: generate_id("msg_"),
                text: String::new(),
                completed: false,
            };
            let item = state.to_item();
            self.message = Some(state);
            events.push(ResponseEvent::OutputItemAdded(OutputItemAddedEvent {
                sequence_number: self.next_sequence_number(),
                output_index,
                item,
            }));
        }

        let Some(message) = self.message.as_mut() else {
            return events;
        };
        message.text.push_str(&text);
        let item_id = message.item_id.clone();
        let output_index = message.output_index;
        events.push(ResponseEvent::OutputTextDelta(OutputTextDeltaEvent {
            sequence_number: self.next_sequence_number(),
            item_id,
            output_index,
            content_index: 0,
            delta: text,
            logprobs: Vec::new(),
        }));
        events
    }

    fn start_reasoning(&mut self, metadata: Option<Value>) -> Vec<ResponseEvent> {
        let mut events = self.finalize_reasoning();
        if let Some(previous) = self.reasoning.take() {
            self.previous_reasoning.push(previous);
        }
        let output_index = self.next_output_index;
        self.next_output_index += 1;
        let state = ReasoningState {
            output_index,
            item_id: generate_id("reasoning_"),
            text: String::new(),
            completed: false,
            provider_metadata: metadata,
        };
        let item = state.to_item();
        self.reasoning = Some(state);
        events.push(ResponseEvent::OutputItemAdded(OutputItemAddedEvent {
            sequence_number: self.next_sequence_number(),
            output_index,
            item,
        }));
        events
    }

    fn on_reasoning_delta(&mut self, text: String) -> Vec<ResponseEvent> {
        if text.is_empty() {
            return Vec::new();
        }
        let mut events = Vec::new();
        if self
            .reasoning
            .as_ref()
            .is_none_or(|reasoning| reasoning.completed)
        {
            events.extend(self.start_reasoning(None));
        }
        let reasoning = self.reasoning.as_mut().expect("reasoning started");
        reasoning.text.push_str(&text);
        let item_id = reasoning.item_id.clone();
        let output_index = reasoning.output_index;
        events.push(ResponseEvent::ReasoningSummaryTextDelta(
            ReasoningSummaryTextDeltaEvent {
                sequence_number: self.next_sequence_number(),
                item_id,
                output_index,
                summary_index: 0,
                delta: text,
            },
        ));
        events
    }

    fn on_tool_call_start(
        &mut self,
        id: String,
        name: String,
        metadata: Option<Value>,
    ) -> Vec<ResponseEvent> {
        let key = if id.is_empty() {
            generate_id("call_")
        } else {
            id
        };

        if let Some(existing) = self.tool_calls.get_mut(&key)
            && !existing.completed
        {
            if existing.name.is_empty() && !name.is_empty() {
                existing.name = name;
            }
            if existing.metadata.is_none() {
                existing.metadata = metadata;
            }
            return Vec::new();
        }
        let key = if self.tool_calls.contains_key(&key) {
            format!("{}_{}", key, self.next_output_index)
        } else {
            key
        };

        let output_index = self.next_output_index;
        self.next_output_index += 1;
        let state = ToolCallState {
            output_index,
            item_id: generate_id("fc_"),
            call_id: key.clone(),
            name,
            arguments: String::new(),
            metadata,
            completed: false,
        };
        let item = state.to_item();
        self.tool_calls.insert(key, state);

        vec![ResponseEvent::OutputItemAdded(OutputItemAddedEvent {
            sequence_number: self.next_sequence_number(),
            output_index,
            item,
        })]
    }

    fn on_tool_call_delta(&mut self, id: String, input_json: String) -> Vec<ResponseEvent> {
        if input_json.is_empty() {
            return Vec::new();
        }

        let mut events = Vec::new();
        let key = if id.is_empty() {
            generate_id("call_")
        } else {
            id
        };

        if !self.tool_calls.contains_key(&key) {
            events.extend(self.on_tool_call_start(key.clone(), String::new(), None));
        }

        let Some(tool_call) = self.tool_calls.get_mut(&key) else {
            return events;
        };
        tool_call.arguments.push_str(&input_json);
        let item_id = tool_call.item_id.clone();
        let output_index = tool_call.output_index;
        events.push(ResponseEvent::FunctionCallArgumentsDelta(
            FunctionCallArgumentsDeltaEvent {
                sequence_number: self.next_sequence_number(),
                item_id,
                output_index,
                delta: input_json,
                field_path: None,
            },
        ));

        events
    }

    fn on_tool_call_end(&mut self, id: String) -> Vec<ResponseEvent> {
        if id.is_empty() {
            return Vec::new();
        }
        self.finalize_tool_call(&id)
    }

    fn next_sequence_number(&mut self) -> u64 {
        let value = self.sequence_number;
        self.sequence_number = self.sequence_number.saturating_add(1);
        value
    }
}

pub fn adapt_provider_stream(
    model: impl Into<String>,
    mut provider_rx: mpsc::UnboundedReceiver<Result<ProviderChunk, InferenceError>>,
) -> InferenceStream {
    let (tx, rx) = mpsc::unbounded_channel();
    let metadata = InferenceStreamMetadataHandle::default();
    let adapter_metadata = metadata.clone();
    let model = model.into();
    let relay = tokio::spawn(async move {
        let relay_started_at = std::time::Instant::now();
        let mut adapter = ResponseEventAdapter::new(model, adapter_metadata);
        let mut started = false;
        let mut chunks_seen: usize = 0;

        loop {
            let chunk_result = tokio::select! {
                biased;
                _ = tx.closed() => return,
                chunk = provider_rx.recv() => match chunk {
                    Some(chunk) => chunk,
                    None => break,
                },
            };
            chunks_seen += 1;
            match chunk_result {
                Ok(ProviderChunk::Error {
                    error_type,
                    message,
                }) if !started => {
                    let _ = tx.send(Err(InferenceError::from_stream_error(
                        error_type.as_deref().unwrap_or("inference_error"),
                        message,
                    )));
                    return;
                }
                Ok(chunk) => {
                    if !started {
                        started = true;
                        for event in adapter.start_events() {
                            if tx.send(Ok(event)).is_err() {
                                return;
                            }
                        }
                    }
                    let events = adapter.ingest(chunk);
                    let terminal = events
                        .iter()
                        .any(|event| matches!(event, ResponseEvent::Done));
                    for event in events {
                        if tx.send(Ok(event)).is_err() {
                            return;
                        }
                    }
                    if terminal {
                        return;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err));
                    return;
                }
            }
        }

        if !started {
            tracing::warn!(
                model = %adapter.model,
                started,
                chunks = chunks_seen,
                elapsed_ms = relay_started_at.elapsed().as_millis() as u64,
                "synthesizing BackendUnavailable: upstream stream closed unexpectedly before first event"
            );
            let _ = tx.send(Err(InferenceError::BackendUnavailable(
                "Upstream stream closed unexpectedly".to_string(),
            )));
            return;
        }

        if !adapter.is_terminal() {
            tracing::warn!(
                model = %adapter.model,
                started,
                chunks = chunks_seen,
                elapsed_ms = relay_started_at.elapsed().as_millis() as u64,
                "synthesizing upstream_unavailable: upstream stream closed unexpectedly before terminal event"
            );
            for event in adapter.on_error_with_type(
                "upstream_unavailable",
                "Upstream stream closed unexpectedly".to_string(),
            ) {
                if tx.send(Ok(event)).is_err() {
                    return;
                }
            }
        }
    });

    let abort = relay.abort_handle();
    InferenceStream::from_channel_with_metadata(rx, metadata).with_cancel(std::sync::Arc::new(
        move || {
            let abort = abort.clone();
            Box::pin(async move {
                abort.abort();
                Ok(())
            })
        },
    ))
}

pub fn generate_id(prefix: &str) -> String {
    format!("{}{}", prefix, Uuid::new_v4().simple())
}

pub fn to_u32_saturating(value: u64) -> u32 {
    value.min(u32::MAX as u64) as u32
}
