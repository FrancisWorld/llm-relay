//! OpenAI-style wire types and the validated internal request model.

use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Conversation roles accepted on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

/// A message after normalisation: content is always plain text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

/// Raw message as sent by clients; content may be a string or a list of parts.
#[derive(Debug, Deserialize)]
pub struct WireMessage {
    pub role: Role,
    pub content: WireContent,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum WireContent {
    Text(String),
    Parts(Vec<WirePart>),
}

#[derive(Debug, Deserialize)]
pub struct WirePart {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum WireStop {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
pub struct WireStreamOptions {
    #[serde(default)]
    pub include_usage: bool,
}

/// `POST /v1/chat/completions` body. Unknown fields are ignored, never forwarded.
#[derive(Debug, Deserialize)]
pub struct WireChatRequest {
    pub model: String,
    pub messages: Vec<WireMessage>,
    #[serde(default)]
    pub stream: bool,
    pub max_tokens: Option<u32>,
    pub max_completion_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub stop: Option<WireStop>,
    pub n: Option<u32>,
    pub stream_options: Option<WireStreamOptions>,
}

/// Limits applied while validating a request.
#[derive(Debug, Clone, Copy)]
pub struct RequestLimits {
    pub max_messages: usize,
    pub max_prompt_chars: usize,
}

/// A validated, normalised chat request: the unit the rest of the gateway works on.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub stream: bool,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub stop: Vec<String>,
    pub include_usage: bool,
}

impl ChatRequest {
    /// Validates and normalises a wire request.
    pub fn from_wire(wire: WireChatRequest, limits: RequestLimits) -> Result<Self, ApiError> {
        if wire.model.trim().is_empty() {
            return Err(ApiError::invalid("`model` must not be empty"));
        }
        if wire.messages.is_empty() {
            return Err(ApiError::invalid(
                "`messages` must contain at least one message",
            ));
        }
        if wire.messages.len() > limits.max_messages {
            return Err(ApiError::invalid(format!(
                "`messages` has {} entries, the limit is {}",
                wire.messages.len(),
                limits.max_messages
            )));
        }
        if wire.n.is_some_and(|n| n != 1) {
            return Err(ApiError::invalid("only `n` = 1 is supported"));
        }
        if wire.temperature.is_some_and(|t| !(0.0..=2.0).contains(&t)) {
            return Err(ApiError::invalid("`temperature` must be between 0 and 2"));
        }
        if wire.top_p.is_some_and(|p| !(0.0..=1.0).contains(&p)) {
            return Err(ApiError::invalid("`top_p` must be between 0 and 1"));
        }
        let max_tokens = wire.max_completion_tokens.or(wire.max_tokens);
        if max_tokens == Some(0) {
            return Err(ApiError::invalid("`max_tokens` must be at least 1"));
        }
        let stop = match wire.stop {
            None => Vec::new(),
            Some(WireStop::One(s)) => vec![s],
            Some(WireStop::Many(v)) => v,
        };
        if stop.len() > 4 {
            return Err(ApiError::invalid("`stop` accepts at most 4 sequences"));
        }

        let mut messages = Vec::with_capacity(wire.messages.len());
        let mut total_chars = 0usize;
        for m in wire.messages {
            let content = match m.content {
                WireContent::Text(t) => t,
                WireContent::Parts(parts) => {
                    let mut buf = String::new();
                    for part in parts {
                        match (part.kind.as_str(), part.text) {
                            ("text", Some(t)) => buf.push_str(&t),
                            (other, _) => {
                                return Err(ApiError::invalid(format!(
                                    "content part type `{other}` is not supported; text only"
                                )));
                            }
                        }
                    }
                    buf
                }
            };
            total_chars += content.chars().count();
            messages.push(Message {
                role: m.role,
                content,
            });
        }
        if total_chars > limits.max_prompt_chars {
            return Err(ApiError::invalid(format!(
                "prompt has {total_chars} characters, the limit is {}",
                limits.max_prompt_chars
            )));
        }

        Ok(Self {
            model: wire.model,
            messages,
            stream: wire.stream,
            max_tokens,
            temperature: wire.temperature,
            top_p: wire.top_p,
            stop,
            include_usage: wire.stream_options.is_some_and(|o| o.include_usage),
        })
    }

    /// Returns a copy addressed to a different (upstream) model name.
    pub fn with_model(&self, model: &str) -> Self {
        Self {
            model: model.to_owned(),
            ..self.clone()
        }
    }

    /// The text of the most recent user message, if any.
    pub fn last_user_text(&self) -> Option<&str> {
        self.messages
            .iter()
            .rev()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.as_str())
    }
}

/// Token accounting for one completion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

impl Usage {
    pub fn new(prompt_tokens: u64, completion_tokens: u64) -> Self {
        Self {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens + completion_tokens,
        }
    }
}

/// Why generation stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FinishReason(pub String);

impl FinishReason {
    pub fn stop() -> Self {
        Self("stop".into())
    }
}

#[derive(Debug, Serialize)]
pub struct ResponseMessage {
    pub role: &'static str,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct Choice {
    pub index: u32,
    pub message: ResponseMessage,
    pub finish_reason: FinishReason,
}

/// Non-streaming response body.
#[derive(Debug, Serialize)]
pub struct ChatResponse {
    pub id: String,
    pub object: &'static str,
    pub created: u64,
    pub model: String,
    pub choices: Vec<Choice>,
    pub usage: Usage,
}

#[derive(Debug, Serialize)]
pub struct Delta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChunkChoice {
    pub index: u32,
    pub delta: Delta,
    pub finish_reason: Option<FinishReason>,
}

/// One `chat.completion.chunk` SSE payload.
#[derive(Debug, Serialize)]
pub struct ChatChunk {
    pub id: String,
    pub object: &'static str,
    pub created: u64,
    pub model: String,
    pub choices: Vec<ChunkChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

impl ChatChunk {
    fn base(id: &str, created: u64, model: &str, choices: Vec<ChunkChoice>) -> Self {
        Self {
            id: id.to_owned(),
            object: "chat.completion.chunk",
            created,
            model: model.to_owned(),
            choices,
            usage: None,
        }
    }

    /// First chunk: announces the assistant role.
    pub fn role(id: &str, created: u64, model: &str) -> Self {
        let delta = Delta {
            role: Some("assistant"),
            content: Some(String::new()),
        };
        Self::base(
            id,
            created,
            model,
            vec![ChunkChoice {
                index: 0,
                delta,
                finish_reason: None,
            }],
        )
    }

    pub fn content(id: &str, created: u64, model: &str, text: String) -> Self {
        let delta = Delta {
            role: None,
            content: Some(text),
        };
        Self::base(
            id,
            created,
            model,
            vec![ChunkChoice {
                index: 0,
                delta,
                finish_reason: None,
            }],
        )
    }

    pub fn finish(id: &str, created: u64, model: &str, reason: FinishReason) -> Self {
        let delta = Delta {
            role: None,
            content: None,
        };
        let choice = ChunkChoice {
            index: 0,
            delta,
            finish_reason: Some(reason),
        };
        Self::base(id, created, model, vec![choice])
    }

    /// Trailing usage-only chunk (`stream_options.include_usage`).
    pub fn usage(id: &str, created: u64, model: &str, usage: Usage) -> Self {
        let mut chunk = Self::base(id, created, model, Vec::new());
        chunk.usage = Some(usage);
        chunk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: RequestLimits = RequestLimits {
        max_messages: 4,
        max_prompt_chars: 100,
    };

    fn parse(json: &str) -> Result<ChatRequest, ApiError> {
        ChatRequest::from_wire(serde_json::from_str(json).unwrap(), LIMITS)
    }

    #[test]
    fn accepts_string_and_part_content() {
        let req = parse(
            r#"{"model":"m","messages":[{"role":"system","content":"be brief"},
            {"role":"user","content":[{"type":"text","text":"hi "},{"type":"text","text":"there"}]}],
            "stop":"END","max_completion_tokens":7,"stream":true,"stream_options":{"include_usage":true}}"#,
        )
        .unwrap();
        assert_eq!(req.messages[1].content, "hi there");
        assert_eq!(req.stop, vec!["END"]);
        assert_eq!(req.max_tokens, Some(7));
        assert!(req.stream && req.include_usage);
        assert_eq!(req.last_user_text(), Some("hi there"));
    }

    #[test]
    fn rejects_invalid_shapes() {
        let bad = [
            r#"{"model":" ","messages":[{"role":"user","content":"x"}]}"#,
            r#"{"model":"m","messages":[]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"n":2}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"temperature":3}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"top_p":1.5}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"max_tokens":0}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"stop":["a","b","c","d","e"]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":[{"type":"image_url"}]}]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"},{"role":"user","content":"x"},{"role":"user","content":"x"},{"role":"user","content":"x"},{"role":"user","content":"x"}]}"#,
        ];
        for body in bad {
            let err = parse(body).unwrap_err();
            assert_eq!(err.status.as_u16(), 400, "{body}");
        }
    }

    #[test]
    fn rejects_oversized_prompts() {
        let long = "x".repeat(101);
        let body = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{long}"}}]}}"#);
        assert!(parse(&body).is_err());
    }

    #[test]
    fn with_model_swaps_only_the_model() {
        let req = parse(r#"{"model":"a","messages":[{"role":"user","content":"x"}]}"#).unwrap();
        let other = req.with_model("b");
        assert_eq!(other.model, "b");
        assert_eq!(other.messages, req.messages);
    }

    #[test]
    fn chunks_serialise_like_openai() {
        let v = serde_json::to_value(ChatChunk::content("id", 1, "m", "hey".into())).unwrap();
        assert_eq!(v["object"], "chat.completion.chunk");
        assert_eq!(v["choices"][0]["delta"]["content"], "hey");
        assert!(v.get("usage").is_none());
        let v = serde_json::to_value(ChatChunk::usage("id", 1, "m", Usage::new(2, 3))).unwrap();
        assert_eq!(v["usage"]["total_tokens"], 5);
        let v =
            serde_json::to_value(ChatChunk::finish("id", 1, "m", FinishReason::stop())).unwrap();
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        let v = serde_json::to_value(ChatChunk::role("id", 1, "m")).unwrap();
        assert_eq!(v["choices"][0]["delta"]["role"], "assistant");
    }
}
