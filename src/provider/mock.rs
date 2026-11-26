//! Deterministic built-in provider. No network, no keys.
//!
//! The reply is a pure function of the conversation, so tests and demos are
//! reproducible. Behaviour is selected by the *upstream model name* of the route:
//!
//! | model              | behaviour                                              |
//! |--------------------|--------------------------------------------------------|
//! | `mock-error`       | always fails with HTTP 503                             |
//! | `mock-ratelimited` | always fails with HTTP 429 and a short `Retry-After`   |
//! | `mock-bad-request` | always fails with HTTP 400 (a client-fault error)      |
//! | `mock-slow`        | sleeps `slow_ms` before answering                      |
//! | anything else      | echoes the last user message                           |
//!
//! Replies are word-based: one word is one token, which keeps usage figures exact and
//! lets `max_tokens` truncation be verified precisely.

use std::time::Duration;

use async_trait::async_trait;
use futures::stream;

use super::{Completion, EventStream, Provider, StreamEvent};
use crate::error::ProviderError;
use crate::tokens;
use crate::types::{ChatRequest, FinishReason, Usage};

#[derive(Debug, Clone, Copy)]
pub struct MockOptions {
    /// Fixed latency before the first byte, for every call.
    pub latency: Duration,
    /// Pause between streamed tokens.
    pub token_delay: Duration,
    /// Extra delay of the `mock-slow` model.
    pub slow: Duration,
}

#[derive(Debug)]
pub struct MockProvider {
    name: String,
    options: MockOptions,
}

impl MockProvider {
    pub fn new(name: String, options: MockOptions) -> Self {
        Self { name, options }
    }

    async fn preflight(&self, req: &ChatRequest) -> Result<(), ProviderError> {
        let mut delay = self.options.latency;
        if req.model == "mock-slow" {
            delay += self.options.slow;
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        match req.model.as_str() {
            "mock-error" => Err(ProviderError::Status {
                status: 503,
                retry_after: None,
                message: "mock provider: injected failure".into(),
            }),
            "mock-ratelimited" => Err(ProviderError::Status {
                status: 429,
                retry_after: Some(Duration::from_millis(50)),
                message: "mock provider: injected rate limit".into(),
            }),
            "mock-bad-request" => Err(ProviderError::Status {
                status: 400,
                retry_after: None,
                message: "mock provider: injected bad request".into(),
            }),
            _ => Ok(()),
        }
    }

    /// The tokens of the reply, already truncated to `max_tokens`, and why it ended.
    fn reply(req: &ChatRequest) -> (Vec<String>, FinishReason) {
        let last = req.last_user_text().unwrap_or("");
        let text = format!(
            "[{}] You said: {} (fingerprint {:08x})",
            req.model,
            last.trim(),
            fingerprint(req)
        );
        let mut words: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
        let mut finish = FinishReason::stop();
        if let Some(max) = req.max_tokens
            && words.len() as u64 > u64::from(max)
        {
            words.truncate(max as usize);
            finish = FinishReason("length".into());
        }
        (words, finish)
    }

    fn usage(req: &ChatRequest, words: &[String]) -> Usage {
        Usage::new(tokens::estimate_messages(&req.messages), words.len() as u64)
    }
}

/// FNV-1a over the conversation: stable across runs and platforms.
fn fingerprint(req: &ChatRequest) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for m in &req.messages {
        for b in m.content.bytes().chain([0u8]) {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
    }
    h
}

fn join(words: &[String]) -> String {
    words.join(" ")
}

#[async_trait]
impl Provider for MockProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn complete(&self, req: &ChatRequest) -> Result<Completion, ProviderError> {
        self.preflight(req).await?;
        let (words, finish_reason) = Self::reply(req);
        let usage = Some(Self::usage(req, &words));
        Ok(Completion {
            text: join(&words),
            finish_reason,
            usage,
        })
    }

    async fn stream(&self, req: &ChatRequest) -> Result<EventStream, ProviderError> {
        self.preflight(req).await?;
        let (words, finish_reason) = Self::reply(req);
        let usage = Self::usage(req, &words);
        let delay = self.options.token_delay;
        // Tokens are produced only when polled: a stalled consumer stalls the producer.
        let state = (0usize, words, Some((finish_reason, usage)));
        let events = stream::unfold(state, move |(i, words, tail)| async move {
            if i < words.len() {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let piece = if i == 0 {
                    words[i].clone()
                } else {
                    format!(" {}", words[i])
                };
                return Some((Ok(StreamEvent::Delta(piece)), (i + 1, words, tail)));
            }
            let (finish_reason, usage) = tail?;
            Some((
                Ok(StreamEvent::Done {
                    finish_reason,
                    usage: Some(usage),
                }),
                (i, words, None),
            ))
        });
        Ok(Box::pin(events))
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;
    use crate::types::{Message, Role};

    fn provider() -> MockProvider {
        MockProvider::new(
            "mock".into(),
            MockOptions {
                latency: Duration::ZERO,
                token_delay: Duration::ZERO,
                slow: Duration::from_millis(500),
            },
        )
    }

    fn req(model: &str, user: &str, max_tokens: Option<u32>) -> ChatRequest {
        ChatRequest {
            model: model.into(),
            messages: vec![Message {
                role: Role::User,
                content: user.into(),
            }],
            stream: false,
            max_tokens,
            temperature: None,
            top_p: None,
            stop: vec![],
            include_usage: false,
        }
    }

    #[tokio::test]
    async fn replies_deterministically_and_reports_exact_usage() {
        let p = provider();
        let a = p
            .complete(&req("mock-echo", "hello world", None))
            .await
            .unwrap();
        let b = p
            .complete(&req("mock-echo", "hello world", None))
            .await
            .unwrap();
        assert_eq!(a, b);
        assert!(a.text.starts_with("[mock-echo] You said: hello world"));
        let usage = a.usage.unwrap();
        assert_eq!(
            usage.completion_tokens,
            a.text.split_whitespace().count() as u64
        );
        assert_eq!(a.finish_reason, FinishReason::stop());
        let c = p
            .complete(&req("mock-echo", "different", None))
            .await
            .unwrap();
        assert_ne!(a.text, c.text);
    }

    #[tokio::test]
    async fn truncates_at_max_tokens() {
        let c = provider()
            .complete(&req("mock-echo", "one two three four", Some(3)))
            .await
            .unwrap();
        assert_eq!(c.text.split_whitespace().count(), 3);
        assert_eq!(c.finish_reason.0, "length");
        assert_eq!(c.usage.unwrap().completion_tokens, 3);
    }

    #[tokio::test]
    async fn injected_failures_have_the_documented_shape() {
        let p = provider();
        let e = p.complete(&req("mock-error", "x", None)).await.unwrap_err();
        assert!(matches!(e, ProviderError::Status { status: 503, .. }));
        let e = p
            .complete(&req("mock-ratelimited", "x", None))
            .await
            .unwrap_err();
        assert!(e.is_retryable() && e.retry_after().is_some());
        let e = p
            .stream(&req("mock-bad-request", "x", None))
            .await
            .err()
            .unwrap();
        assert!(e.is_client_fault());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_model_waits() {
        let start = tokio::time::Instant::now();
        provider()
            .complete(&req("mock-slow", "x", None))
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(500));
    }

    #[tokio::test]
    async fn stream_concatenates_to_the_complete_reply() {
        let p = provider();
        let r = req("mock-echo", "stream me please", None);
        let full = p.complete(&r).await.unwrap();
        let mut events = p.stream(&r).await.unwrap();
        let mut text = String::new();
        let mut done = None;
        while let Some(ev) = events.next().await {
            match ev.unwrap() {
                StreamEvent::Delta(d) => text.push_str(&d),
                StreamEvent::Done {
                    finish_reason,
                    usage,
                } => done = Some((finish_reason, usage)),
            }
        }
        assert_eq!(text, full.text);
        assert_eq!(done, Some((full.finish_reason, full.usage)));
    }

    #[tokio::test(start_paused = true)]
    async fn token_delay_paces_the_stream() {
        let p = MockProvider::new(
            "m".into(),
            MockOptions {
                latency: Duration::ZERO,
                token_delay: Duration::from_millis(10),
                slow: Duration::ZERO,
            },
        );
        let start = tokio::time::Instant::now();
        let events: Vec<_> = p
            .stream(&req("mock-echo", "a b", None))
            .await
            .unwrap()
            .collect()
            .await;
        assert!(events.len() >= 3);
        assert!(start.elapsed() >= Duration::from_millis(10 * (events.len() as u64 - 1)));
        assert_eq!(provider().name(), "mock");
    }
}
