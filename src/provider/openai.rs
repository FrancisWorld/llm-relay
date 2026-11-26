//! Adapter for servers that speak the OpenAI chat completions protocol.
//!
//! Works against anything exposing `POST {base_url}/chat/completions` with optional
//! SSE streaming. Real hosted providers were **not** exercised while building this
//! project; the adapter is verified against wiremock servers that mimic the protocol.

use std::collections::VecDeque;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use futures::stream::{self, BoxStream};
use http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use super::sse::SseDecoder;
use super::{Completion, EventStream, Provider, StreamEvent};
use crate::error::ProviderError;
use crate::telemetry;
use crate::types::{ChatRequest, FinishReason, Usage};

pub struct OpenAiProvider {
    name: String,
    client: reqwest::Client,
    url: String,
    api_key: Option<String>,
    timeout: Duration,
}

impl OpenAiProvider {
    pub fn new(
        name: String,
        base_url: &str,
        api_key: Option<String>,
        timeout: Duration,
        allow_private_upstreams: bool,
    ) -> Result<Self, anyhow::Error> {
        crate::ssrf::check_url(base_url, allow_private_upstreams)
            .map_err(|reason| anyhow::anyhow!("provider `{name}`: {reason}"))?;
        let client = reqwest::Client::builder()
            // A redirect could bounce the request (and the API key) to an internal host.
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(crate::ssrf::SafeResolver {
                allow_private: allow_private_upstreams,
            })
            .connect_timeout(Duration::from_secs(10))
            // Applies between reads, so long-running streams are fine while stalled ones fail.
            .read_timeout(timeout)
            .build()?;
        Ok(Self {
            name,
            client,
            url: format!("{}/chat/completions", base_url.trim_end_matches('/')),
            api_key,
            timeout,
        })
    }

    fn body(req: &ChatRequest, stream: bool) -> Value {
        let mut body = json!({
            "model": req.model,
            "messages": req.messages,
            "stream": stream,
        });
        let map = body.as_object_mut().expect("json! object");
        if let Some(v) = req.max_tokens {
            map.insert("max_tokens".into(), json!(v));
        }
        if let Some(v) = req.temperature {
            map.insert("temperature".into(), json!(v));
        }
        if let Some(v) = req.top_p {
            map.insert("top_p".into(), json!(v));
        }
        if !req.stop.is_empty() {
            map.insert("stop".into(), json!(req.stop));
        }
        if stream {
            map.insert("stream_options".into(), json!({ "include_usage": true }));
        }
        body
    }

    async fn send(
        &self,
        req: &ChatRequest,
        stream: bool,
    ) -> Result<reqwest::Response, ProviderError> {
        let mut headers = HeaderMap::new();
        telemetry::inject_current(&mut headers);
        let mut call = self
            .client
            .post(&self.url)
            .headers(headers)
            .json(&Self::body(req, stream));
        if let Some(key) = &self.api_key {
            call = call.bearer_auth(key);
        }
        if !stream {
            call = call.timeout(self.timeout);
        }
        let response = call.send().await.map_err(map_transport)?;
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        Err(ProviderError::Status {
            status,
            retry_after,
        })
    }
}

/// Maps a transport failure to a fixed label. Error text from the HTTP stack can quote
/// parts of the exchange, so it is deliberately not propagated.
fn map_transport(e: reqwest::Error) -> ProviderError {
    if e.is_timeout() {
        ProviderError::Timeout
    } else if e.is_connect() {
        ProviderError::Connect("connection failed")
    } else if e.is_decode() {
        ProviderError::Protocol("undecodable response body")
    } else {
        ProviderError::Protocol("transport error")
    }
}

#[derive(Deserialize)]
struct WireUsage {
    prompt_tokens: u64,
    completion_tokens: u64,
}

impl From<WireUsage> for Usage {
    fn from(u: WireUsage) -> Self {
        Usage::new(u.prompt_tokens, u.completion_tokens)
    }
}

#[derive(Deserialize)]
struct WireCompletion {
    choices: Vec<WireChoice>,
    usage: Option<WireUsage>,
}

#[derive(Deserialize)]
struct WireChoice {
    message: Option<WireMessage>,
    delta: Option<WireMessage>,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct WireMessage {
    content: Option<String>,
}

#[async_trait]
impl Provider for OpenAiProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn complete(&self, req: &ChatRequest) -> Result<Completion, ProviderError> {
        let response = self.send(req, false).await?;
        let parsed: WireCompletion = response.json().await.map_err(map_transport)?;
        let choice = parsed
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| ProviderError::Protocol("response has no choices"))?;
        Ok(Completion {
            text: choice.message.and_then(|m| m.content).unwrap_or_default(),
            finish_reason: FinishReason(choice.finish_reason.unwrap_or_else(|| "stop".into())),
            usage: parsed.usage.map(Usage::from),
        })
    }

    async fn stream(&self, req: &ChatRequest) -> Result<EventStream, ProviderError> {
        let response = self.send(req, true).await?;
        Ok(Box::pin(event_stream(response.bytes_stream().boxed())))
    }
}

struct StreamState {
    body: BoxStream<'static, Result<Bytes, reqwest::Error>>,
    decoder: SseDecoder,
    queue: VecDeque<Result<StreamEvent, ProviderError>>,
    finish: Option<FinishReason>,
    usage: Option<Usage>,
    ended: bool,
}

impl StreamState {
    fn finish_event(&mut self) {
        let finish_reason = self.finish.take().unwrap_or_else(FinishReason::stop);
        let usage = self.usage.take();
        self.queue.push_back(Ok(StreamEvent::Done {
            finish_reason,
            usage,
        }));
        self.ended = true;
    }

    fn fail(&mut self, error: ProviderError) {
        self.queue.push_back(Err(error));
        self.ended = true;
    }

    fn handle(&mut self, payload: &str) {
        if self.ended {
            return;
        }
        if payload.trim() == "[DONE]" {
            self.finish_event();
            return;
        }
        match serde_json::from_str::<WireCompletion>(payload) {
            // serde's message can quote the offending value, so it is dropped.
            Err(_) => self.fail(ProviderError::Protocol("invalid stream chunk")),
            Ok(chunk) => {
                if let Some(u) = chunk.usage {
                    self.usage = Some(u.into());
                }
                if let Some(choice) = chunk.choices.into_iter().next() {
                    if let Some(text) = choice
                        .delta
                        .and_then(|d| d.content)
                        .filter(|t| !t.is_empty())
                    {
                        self.queue.push_back(Ok(StreamEvent::Delta(text)));
                    }
                    if let Some(reason) = choice.finish_reason {
                        self.finish = Some(FinishReason(reason));
                    }
                }
            }
        }
    }
}

/// Turns an SSE byte stream into normalised events. A stream that ends without
/// `[DONE]` is accepted only if the upstream already reported a finish reason.
fn event_stream(
    body: BoxStream<'static, Result<Bytes, reqwest::Error>>,
) -> impl futures::Stream<Item = Result<StreamEvent, ProviderError>> + Send {
    let state = StreamState {
        body,
        decoder: SseDecoder::new(),
        queue: VecDeque::new(),
        finish: None,
        usage: None,
        ended: false,
    };
    stream::unfold(state, |mut st| async move {
        loop {
            if let Some(item) = st.queue.pop_front() {
                return Some((item, st));
            }
            if st.ended {
                return None;
            }
            match st.body.next().await {
                Some(Ok(bytes)) => {
                    for payload in st.decoder.push(&bytes) {
                        st.handle(&payload);
                    }
                }
                Some(Err(e)) => st.fail(map_transport(e)),
                None if st.finish.is_some() => st.finish_event(),
                None => st.fail(ProviderError::Protocol("stream ended before completion")),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Message, Role};

    #[test]
    fn request_body_carries_only_set_parameters() {
        let req = ChatRequest {
            model: "up".into(),
            messages: vec![Message {
                role: Role::User,
                content: "hi".into(),
            }],
            stream: true,
            max_tokens: Some(9),
            temperature: Some(0.0),
            top_p: None,
            stop: vec!["x".into()],
            include_usage: false,
        };
        let v = OpenAiProvider::body(&req, true);
        assert_eq!(v["model"], "up");
        assert_eq!(v["messages"][0]["role"], "user");
        assert_eq!(v["max_tokens"], 9);
        assert_eq!(v["stop"][0], "x");
        assert_eq!(v["stream_options"]["include_usage"], true);
        assert!(v.get("top_p").is_none());
        let v = OpenAiProvider::body(&req, false);
        assert!(v.get("stream_options").is_none());
        assert_eq!(v["stream"], false);
    }

    async fn run(chunks: Vec<&'static str>) -> Vec<Result<StreamEvent, ProviderError>> {
        let body = stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from(c)))).boxed();
        event_stream(body).collect().await
    }

    #[tokio::test]
    async fn parses_deltas_finish_and_usage() {
        let events = run(vec![
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"},",
            "\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n",
        ])
        .await;
        assert_eq!(
            events,
            vec![
                Ok(StreamEvent::Delta("Hel".into())),
                Ok(StreamEvent::Delta("lo".into())),
                Ok(StreamEvent::Done {
                    finish_reason: FinishReason::stop(),
                    usage: Some(Usage::new(3, 2))
                }),
            ]
        );
    }

    #[tokio::test]
    async fn accepts_missing_done_after_finish_reason() {
        let events = run(vec![
            "data: {\"choices\":[{\"delta\":{\"content\":\"a\"},\"finish_reason\":\"length\"}]}\n\n",
        ])
        .await;
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[1],
            Ok(StreamEvent::Done {
                finish_reason: FinishReason("length".into()),
                usage: None
            })
        );
    }

    #[tokio::test]
    async fn truncated_and_malformed_streams_are_errors() {
        let events = run(vec![
            "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n",
        ])
        .await;
        assert!(matches!(
            events.last(),
            Some(Err(ProviderError::Protocol(_)))
        ));
        let events = run(vec!["data: not json\n\n", "data: [DONE]\n\n"]).await;
        assert_eq!(events.len(), 1, "nothing is emitted after a protocol error");
        assert!(matches!(events[0], Err(ProviderError::Protocol(_))));
    }
}
