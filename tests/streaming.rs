//! Streaming behaviour over a real socket: backpressure, client cancellation, idle
//! timeouts and graceful shutdown. A scripted provider makes production and
//! cancellation of upstream chunks observable.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use futures::stream;
use llm_relay::error::ProviderError;
use llm_relay::pricing::PriceTable;
use llm_relay::provider::{Completion, EventStream, Provider, ProviderMap, StreamEvent};
use llm_relay::types::{ChatRequest, FinishReason, Usage};
use serde_json::{Value, json};

#[derive(Clone)]
struct Scripted {
    chunks: usize,
    chunk_len: usize,
    delay: Duration,
    stall_after: Option<usize>,
    produced: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
}

impl Scripted {
    fn new(chunks: usize, chunk_len: usize) -> Self {
        Self {
            chunks,
            chunk_len,
            delay: Duration::ZERO,
            stall_after: None,
            produced: Arc::default(),
            dropped: Arc::default(),
        }
    }
}

/// Flags the upstream stream as dropped, i.e. the upstream request was abandoned.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Provider for Scripted {
    fn name(&self) -> &str {
        "scripted"
    }

    async fn complete(&self, _: &ChatRequest) -> Result<Completion, ProviderError> {
        Err(ProviderError::Protocol(
            "scripted provider only streams".into(),
        ))
    }

    async fn stream(&self, _: &ChatRequest) -> Result<EventStream, ProviderError> {
        let me = self.clone();
        let state = (0usize, DropFlag(Arc::clone(&self.dropped)));
        Ok(Box::pin(stream::unfold(state, move |(i, flag)| {
            let me = me.clone();
            async move {
                if !me.delay.is_zero() {
                    tokio::time::sleep(me.delay).await;
                }
                if me.stall_after == Some(i) {
                    futures::future::pending::<()>().await;
                }
                if i < me.chunks {
                    me.produced.fetch_add(1, Ordering::SeqCst);
                    let text = format!(" {}", "x".repeat(me.chunk_len));
                    return Some((Ok(StreamEvent::Delta(text)), (i + 1, flag)));
                }
                if i == me.chunks {
                    let done = StreamEvent::Done {
                        finish_reason: FinishReason::stop(),
                        usage: Some(Usage::new(3, me.chunks as u64)),
                    };
                    return Some((Ok(done), (i + 1, flag)));
                }
                None
            }
        })))
    }
}

fn config(audit: &std::path::Path, extra_server: &str) -> String {
    let base = config_text(
        audit,
        "",
        "[redaction]\nenabled = false\n\n[[providers]]\nname = \"scripted\"\nkind = \"mock\"\n\n[[models]]\nname = \"scripted-model\"\nroutes = [{ provider = \"scripted\", model = \"s\" }]\n",
    );
    base.replace(
        "request_timeout_secs = 10",
        &format!("request_timeout_secs = 10\n{extra_server}"),
    )
}

async fn start(script: &Scripted, extra_server: &str) -> TestServer {
    let mut m = ProviderMap::new();
    m.insert("scripted".into(), Arc::new(script.clone()));
    let extra = extra_server.to_owned();
    TestServer::start_with(move |p| config(p, &extra), m, PriceTable::default()).await
}

fn stream_request(s: &TestServer) -> reqwest::RequestBuilder {
    s.client
        .post(s.url("/v1/chat/completions"))
        .bearer_auth(ACME_KEY)
        .json(&json!({
            "model": "scripted-model", "stream": true, "max_tokens": 100000,
            "messages": [{"role": "user", "content": "go"}]
        }))
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..300 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn slow_consumers_throttle_the_upstream_instead_of_buffering_it() {
    let script = Scripted::new(400, 64 * 1024);
    let s = start(&script, "").await;
    let mut response = stream_request(&s).send().await.unwrap();
    assert_eq!(response.status(), 200);

    // Do not read. Kernel buffers plus the bounded channel can absorb only a few MB.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let early = script.produced.load(Ordering::SeqCst);
    assert!(
        early < 150,
        "upstream ran ahead of a stalled client: {early} of 400 chunks produced"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        script.produced.load(Ordering::SeqCst),
        early,
        "production stays paused while the client is stalled"
    );

    // Resume reading: everything arrives and nothing was lost.
    let mut bytes = 0usize;
    while let Some(chunk) = response.chunk().await.unwrap() {
        bytes += chunk.len();
    }
    assert_eq!(script.produced.load(Ordering::SeqCst), 400);
    assert!(bytes > 400 * 64 * 1024);
    s.stop().await;
}

#[tokio::test]
async fn client_disconnect_cancels_upstream_settles_budget_and_is_audited() {
    let mut script = Scripted::new(1_000_000, 8);
    script.delay = Duration::from_millis(5);
    let mut m = ProviderMap::new();
    m.insert("scripted".into(), Arc::new(script.clone()));
    let s = TestServer::start_with(
        |p| {
            config(p, "").replace(
                "api_key_sha256 = ",
                "budget = { tokens = 200000, window_secs = 3600 }\napi_key_sha256 = ",
            )
        },
        m,
        PriceTable::default(),
    )
    .await;

    let mut response = stream_request(&s).send().await.unwrap();
    let first = response.chunk().await.unwrap().unwrap();
    assert!(!first.is_empty());
    drop(response);

    wait_until("upstream stream to be dropped", || {
        script.dropped.load(Ordering::SeqCst)
    })
    .await;
    let produced = script.produced.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        script.produced.load(Ordering::SeqCst),
        produced,
        "no production after cancellation"
    );

    let rows = s.audit().await;
    assert_eq!(rows[0].record.outcome, "client_cancelled");
    assert_eq!(rows[0].record.http_status, 499);
    let used = s
        .admin_get("/admin/usage")
        .await
        .json::<Value>()
        .await
        .unwrap()["tenants"]["acme"]["used_tokens"]
        .as_u64()
        .unwrap();
    assert!(
        used < 5_000,
        "reservation of ~100k tokens must be settled down to actual use, got {used}"
    );
    assert_eq!(
        used,
        rows[0].record.prompt_tokens + rows[0].record.completion_tokens
    );
    let m = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(m.contains("llm_relay_client_cancellations_total 1"), "{m}");
    assert!(m.contains("llm_relay_active_streams 0"), "{m}");
    s.stop().await;
}

#[tokio::test]
async fn a_stalled_upstream_is_cut_off_with_an_error_event() {
    let mut script = Scripted::new(10, 4);
    script.stall_after = Some(2);
    let mut m = ProviderMap::new();
    m.insert("scripted".into(), Arc::new(script.clone()));
    let s = TestServer::start_with(
        |p| {
            format!(
                "{}\n[resilience]\nstream_idle_timeout_ms = 300\n",
                config(p, "").replace("[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 20\n", "")
            )
        },
        m,
        PriceTable::default(),
    )
    .await;
    let body = stream_request(&s)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let payloads = sse_payloads(&body);
    let last: Value = serde_json::from_str(payloads.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "upstream_timeout");
    assert!(script.dropped.load(Ordering::SeqCst));
    assert_eq!(s.audit().await[0].record.outcome, "stream_error");
    s.stop().await;
}

#[tokio::test]
async fn graceful_shutdown_lets_open_streams_finish_but_refuses_new_connections() {
    let mut script = Scripted::new(20, 8);
    script.delay = Duration::from_millis(60);
    let mut s = start(&script, "").await;
    let mut response = stream_request(&s).send().await.unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&response.chunk().await.unwrap().unwrap());

    s.trigger_shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        s.client.get(s.url("/healthz")).send().await.is_err(),
        "listener is closed after shutdown"
    );

    while let Some(chunk) = response.chunk().await.unwrap() {
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(body).unwrap();
    assert!(
        text.trim_end().ends_with("data: [DONE]"),
        "in-flight stream completed: {text}"
    );
    assert_eq!(sse_text(&text).matches('x').count(), 20 * 8);
    let handle = s.take_handle();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("serve returns")
            .unwrap()
            .is_ok()
    );
    s.app.shutdown().await;
}

#[tokio::test]
async fn shutdown_gives_up_on_streams_that_outlive_the_grace_period() {
    let mut script = Scripted::new(usize::MAX - 2, 8);
    script.delay = Duration::from_millis(20);
    let mut s = start(&script, "shutdown_grace_secs = 1").await;
    let mut response = stream_request(&s).send().await.unwrap();
    response.chunk().await.unwrap().unwrap();
    s.trigger_shutdown();
    let started = std::time::Instant::now();
    let handle = s.take_handle();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("serve must return after the grace period")
        .unwrap()
        .unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(3),
        "{took:?}"
    );
    s.app.shutdown().await;
}
