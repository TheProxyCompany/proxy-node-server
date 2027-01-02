#![allow(unused_imports)]
use super::*;

#[derive(Debug, Clone)]
pub(crate) struct NormalizedChatInstance {
    pub(crate) messages: Vec<ChatMessage>,
    pub(crate) max_completion_tokens: Option<i32>,
    pub(crate) temperature: f64,
    pub(crate) top_p: Option<f64>,
    pub(crate) top_k: Option<i32>,
    pub(crate) min_p: Option<f64>,
    pub(crate) logprobs: bool,
    pub(crate) top_logprobs: i32,
    pub(crate) tools: Option<Vec<Value>>,
    pub(crate) response_format: Option<Value>,
    pub(crate) stop_sequences: Vec<String>,
    pub(crate) best_of: i32,
    pub(crate) final_candidates: i32,
    pub(crate) task: Option<String>,
    pub(crate) reasoning_effort: Option<String>,
}

pub(crate) fn build_instance_inference_request(
    model: &ReadyModel,
    instance: &NormalizedChatInstance,
    request: &ChatCompletionRequest,
) -> Result<InferenceRequest, String> {
    let mut inference = build_inference_request(model, instance, request.tool_choice.as_ref())?;
    let no_reasoning = request.reasoning.is_none() && request.reasoning_effort.is_none();
    if no_reasoning {
        inference.reasoning = None;
    }
    let is_orchard = model.model.auth_provider.as_deref().is_some_and(|p| {
        p.eq_ignore_ascii_case("orchard") || p.eq_ignore_ascii_case("remote_orchard")
    });
    if !is_orchard {
        if request.temperature.is_none() {
            inference.temperature = None;
        }
        if request.top_p.is_none() {
            inference.top_p = None;
        }
        if request.min_p.is_none() {
            inference.min_p = None;
        }
        if request.best_of.is_none() {
            inference.best_of = None;
        }
        inference.final_candidates = None;
    }
    inference.parallel_tool_calls = request.parallel_tool_calls;
    if model.model.auth_provider.as_deref() == Some("proxy-credits")
        && model.model.api_format == crate::inference::ApiFormat::ChatCompletions
    {
        let mut config = inference
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(tools) = &instance.tools {
            config.insert("tools".into(), json!(tools));
        }
        if !config.is_empty() {
            inference.model.request_config = Some(Value::Object(config));
        }
    }
    if let Some(cache_control) = request.cache_control.as_ref().filter(|value| {
        !value.is_null() && anthropic_reasoning::is_anthropic_model(&model.model.name)
    }) {
        let mut config = inference
            .model
            .request_config
            .take()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        config.insert("cache_control".into(), cache_control.clone());
        inference.model.request_config = Some(Value::Object(config));
    }
    Ok(inference)
}

pub(crate) fn build_inference_request(
    model: &ReadyModel,
    instance: &NormalizedChatInstance,
    tool_choice: Option<&Value>,
) -> Result<InferenceRequest, String> {
    let messages = instance
        .messages
        .iter()
        .map(ChatMessage::to_inference_message)
        .collect::<Result<Vec<_>, _>>()?;
    let mut request = InferenceRequest::new(model.model.clone(), messages);
    if let Some(max_tokens) = instance.max_completion_tokens {
        request.max_tokens = Some(max_tokens as u32);
    }
    request.temperature = Some(instance.temperature as f32);
    request.top_p = instance.top_p.map(|value| value as f32);
    request.top_k = instance.top_k;
    request.min_p = instance.min_p;
    if !instance.stop_sequences.is_empty() {
        request.stop_sequences = Some(dedupe_stop_sequences(instance.stop_sequences.clone()));
    }
    request.n = Some(instance.final_candidates);
    request.best_of = Some(instance.best_of);
    request.final_candidates = Some(instance.final_candidates);
    request.core_tools = instance
        .tools
        .as_ref()
        .map(|tools| parse_tools(tools))
        .transpose()?;
    request.tool_choice = tool_choice.map(parse_tool_choice).transpose()?;
    request.response_format = instance.response_format.clone();
    request.reasoning = match instance.reasoning_effort.as_deref() {
        Some("none") => Some(false),
        Some(_) => Some(true),
        None => None,
    };
    request.reasoning_effort = instance.reasoning_effort.clone();
    request.task_name = instance.task.clone();
    if instance.logprobs && instance.top_logprobs > 0 {
        request.top_logprobs = Some(instance.top_logprobs);
    }
    Ok(request)
}

pub(crate) fn normalize_chat_request(
    request: &ChatCompletionRequest,
) -> Result<Vec<NormalizedChatInstance>, String> {
    let batch_size = match &request.messages {
        OneOrMany::One(_) => 1,
        OneOrMany::Many(values) => values.len(),
    };
    let conversations = request.messages.broadcast(batch_size, "messages")?;
    if conversations.is_empty() {
        return Err("messages must contain at least one conversation history".to_string());
    }
    if request.n < 1 {
        return Err("n must be at least 1.".to_string());
    }

    let max_completion_tokens = broadcast_or(
        &request.max_completion_tokens,
        batch_size,
        "max_completion_tokens",
        0,
    )?;
    let temperatures = broadcast_or(&request.temperature, batch_size, "temperature", 1.0)?;
    let top_ps = broadcast_or(&request.top_p, batch_size, "top_p", 1.0)?;
    let top_ks = broadcast_or(&request.top_k, batch_size, "top_k", -1)?;
    let min_ps = broadcast_or(&request.min_p, batch_size, "min_p", 0.0)?;
    let logprobs = broadcast_or(&request.logprobs, batch_size, "logprobs", false)?;
    let top_logprobs = broadcast_or(&request.top_logprobs, batch_size, "top_logprobs", 0)?;
    let tools = broadcast_or(&request.tools, batch_size, "tools", Vec::new())?;
    let response_formats = broadcast_or(
        &request.response_format,
        batch_size,
        "response_format",
        None,
    )?;
    let stop_sequences = request
        .stop
        .as_ref()
        .map(|value| value.normalize(batch_size))
        .transpose()?
        .unwrap_or_else(|| vec![Vec::new(); batch_size]);
    let tasks = broadcast_or(&request.task, batch_size, "task", None)?;

    let reasoning_inputs = match (&request.reasoning, &request.reasoning_effort) {
        (Some(reasoning), Some(reasoning_effort)) => {
            let reasonings = reasoning.broadcast(batch_size, "reasoning")?;
            let efforts = reasoning_effort.broadcast(batch_size, "reasoning_effort")?;
            reasonings
                .into_iter()
                .zip(efforts)
                .map(|(r, e)| match (r, e) {
                    (Some(ReasoningValue::Bool(false)), _) => Ok(Some("none".to_string())),
                    (_, Some(effort)) => normalize_reasoning_effort(effort.as_str()),
                    (Some(reasoning), None) => reasoning.normalize(),
                    (None, None) => Ok(None),
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        (Some(reasoning), None) => reasoning
            .broadcast(batch_size, "reasoning")?
            .into_iter()
            .map(|value| match value {
                Some(reasoning) => reasoning.normalize(),
                None => Ok(None),
            })
            .collect::<Result<Vec<_>, _>>()?,
        (None, Some(reasoning_effort)) => reasoning_effort
            .broadcast(batch_size, "reasoning_effort")?
            .into_iter()
            .map(|value| match value {
                Some(reasoning_effort) => normalize_reasoning_effort(reasoning_effort.as_str()),
                None => Ok(None),
            })
            .collect::<Result<Vec<_>, _>>()?,
        (None, None) => vec![None; batch_size],
    };

    let raw_best_of = broadcast_or(&request.best_of, batch_size, "best_of", request.n)?;

    let stream_requested = request.stream.unwrap_or(false);
    let mut instances = Vec::with_capacity(batch_size);
    for index in 0..batch_size {
        let conversation = conversations[index].clone();
        if conversation.is_empty() {
            return Err("each conversation history must contain at least one message".to_string());
        }

        let temperature = temperatures[index];
        validate_range("temperature", temperature, 0.0, 2.0)?;
        let top_p = top_ps[index];
        validate_range("top_p", top_p, 0.0, 1.0)?;
        if top_ks[index] > 0 {
            validate_range("top_k", top_ks[index], 1, 100)?;
        }
        let min_p = min_ps[index];
        validate_range("min_p", min_p, 0.0, 1.0)?;
        if top_logprobs[index] > 0 {
            validate_range("top_logprobs", top_logprobs[index], 0, 20)?;
        }

        let candidate_best_of = raw_best_of[index];
        if candidate_best_of < request.n {
            return Err(format!(
                "'best_of' ({candidate_best_of}) must be greater than or equal to 'n' ({}) for batch index {index}.",
                request.n
            ));
        }
        if stream_requested && candidate_best_of > request.n {
            return Err(
                "Parameter 'best_of' greater than 'n' is not supported when 'stream' is true."
                    .to_string(),
            );
        }

        instances.push(NormalizedChatInstance {
            messages: conversation,
            max_completion_tokens: (max_completion_tokens[index] > 0)
                .then_some(max_completion_tokens[index]),
            temperature,
            top_p: Some(top_p),
            top_k: (top_ks[index] > 0).then_some(top_ks[index]),
            min_p: Some(min_p),
            logprobs: logprobs[index],
            top_logprobs: if logprobs[index] {
                top_logprobs[index]
            } else {
                0
            },
            tools: if tools[index].is_empty() {
                None
            } else {
                Some(tools[index].clone())
            },
            response_format: response_formats[index].clone(),
            stop_sequences: stop_sequences[index].clone(),
            best_of: candidate_best_of,
            final_candidates: request.n,
            task: tasks[index].clone(),
            reasoning_effort: reasoning_inputs[index].clone(),
        });
    }

    Ok(instances)
}

pub(crate) fn broadcast_or<T: Clone>(
    field: &Option<OneOrMany<T>>,
    batch_size: usize,
    name: &str,
    default: T,
) -> Result<Vec<T>, String> {
    field
        .as_ref()
        .map(|value| value.broadcast(batch_size, name))
        .transpose()
        .map(|opt| opt.unwrap_or_else(|| vec![default; batch_size]))
}

pub(crate) fn function_field<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Option<&'a Value> {
    object
        .get("function")
        .and_then(Value::as_object)
        .and_then(|function| function.get(key))
        .or_else(|| object.get(key))
}

pub(crate) fn parse_tools(tools: &[Value]) -> Result<Vec<Tool>, String> {
    let mut parsed = Vec::new();
    for tool in tools {
        let Some(object) = tool.as_object() else {
            continue;
        };
        let tool_type = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("function");
        if tool_type != "function" {
            return Err(format!("Unsupported chat tool type '{tool_type}'"));
        }
        let name = function_field(object, "name")
            .and_then(Value::as_str)
            .ok_or_else(|| "Function tool is missing name".to_string())?;
        let parameters = function_field(object, "parameters")
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
        let description = function_field(object, "description")
            .and_then(Value::as_str)
            .unwrap_or(name);

        parsed.push(Tool {
            name: name.to_string(),
            description: description.to_string(),
            input_schema: parameters,
        });
    }
    Ok(parsed)
}

pub(crate) fn parse_tool_choice(value: &Value) -> Result<ToolChoice, String> {
    match value {
        Value::Null => Ok(ToolChoice::Auto),
        Value::String(raw) => match raw.as_str() {
            "auto" => Ok(ToolChoice::Auto),
            "required" => Ok(ToolChoice::Required),
            "none" => Ok(ToolChoice::None),
            other => Err(format!("Unsupported tool_choice '{other}'.")),
        },
        Value::Object(object) => {
            let name = function_field(object, "name")
                .and_then(Value::as_str)
                .ok_or_else(|| "tool_choice object is missing function name".to_string())?;
            Ok(ToolChoice::Tool {
                name: name.to_string(),
            })
        }
        other => Err(format!("Unsupported tool_choice payload: {other}")),
    }
}

pub(crate) fn tool_call_to_block(tool_call: &Value) -> Result<Option<ContentBlock>, String> {
    let Some(object) = tool_call.as_object() else {
        return Ok(None);
    };
    let Some(name) = function_field(object, "name").and_then(Value::as_str) else {
        return Ok(None);
    };

    let arguments = function_field(object, "arguments")
        .map(value_to_string)
        .unwrap_or_else(|| "{}".to_string());

    Ok(Some(ContentBlock::ToolUse {
        id: object
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("tool_call")
            .to_string(),
        name: name.to_string(),
        input: parse_json_string(arguments.as_str()),
        provider_metadata: tool_call_metadata(tool_call)?,
    }))
}

pub(crate) fn tool_call_metadata(call: &Value) -> Result<Option<Value>, String> {
    if let Some(fields) = call["extra_content"].as_object()
        && fields.contains_key("google")
        && fields.len() != 1
    {
        return Err("Unsupported chat extra_content".into());
    }
    Ok(google_tool_metadata(call))
}

pub(crate) fn parse_json_string(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

pub(crate) fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub(crate) fn normalize_reasoning_effort(value: &str) -> Result<Option<String>, String> {
    let normalized = value.trim().to_lowercase();
    match normalized.as_str() {
        "adaptive" | "auto" | "dynamic" => Ok(Some("adaptive".to_string())),
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" => Ok(Some(normalized)),
        _ => Err(format!(
            "Invalid reasoning effort '{value}'. Expected one of [\"adaptive\", \"high\", \"low\", \"medium\", \"minimal\", \"xhigh\", \"max\"]."
        )),
    }
}

pub(crate) fn validate_range<T: PartialOrd + std::fmt::Display>(
    field_name: &str,
    value: T,
    minimum: T,
    maximum: T,
) -> Result<(), String> {
    if value < minimum || value > maximum {
        return Err(format!("'{field_name}' out of range: {value}"));
    }
    Ok(())
}

pub(crate) fn parse_extra_content(role: Role, extra: &Value) -> Result<Vec<ContentBlock>, String> {
    if role != Role::Assistant {
        return Err("Thinking history requires an assistant message".into());
    }
    if extra.as_object().is_none_or(|fields| fields.len() != 1) {
        return Err("Unsupported chat extra_content".into());
    }
    if extra.get("google").is_some() {
        let block = google_tool_metadata(extra).ok_or("Invalid Google thought signature")?;
        return Ok(vec![ContentBlock::ProviderReasoning {
            provider: "google".into(),
            block,
        }]);
    }
    let blocks = extra["anthropic"]["thinking"]
        .as_array()
        .ok_or("Unsupported chat extra_content")?;
    let mut out = Vec::with_capacity(blocks.len());
    for block in blocks {
        anthropic_reasoning::validate_block(block, true).map_err(|error| error.to_string())?;
        out.push(ContentBlock::ProviderReasoning {
            provider: "anthropic".into(),
            block: block.clone(),
        });
    }
    Ok(out)
}

pub(crate) fn dedupe_stop_sequences(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for value in values {
        if !value.is_empty() && seen.insert(value.clone()) {
            unique.push(value);
        }
    }
    unique
}
