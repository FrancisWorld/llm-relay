//! Streaming responses.
//!
//! A pump task reads the upstream event stream and writes SSE events into a *bounded*
//! channel that backs the HTTP response body. That channel is the whole backpressure
//! story: when the client reads slowly the channel fills, `send` suspends, the pump
//! stops polling upstream, and TCP flow control pushes back on the provider. Memory per
//! stream is bounded by `server.stream_buffer` events regardless of how fast the
//! provider produces.
//!
//! Cancellation works the other way round. If the client disconnects, the response
//! body (and with it the channel receiver) is dropped; the pump notices, drops the
//! upstream stream (which aborts the provider request), settles the token budget with
//! an estimate of what was actually produced, and records `client_cancelled`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use prometheus::IntGauge;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::cache::CachedCompletion;
use crate::error::{ApiError, ProviderError};
use crate::gateway::{App, Outcome, RequestContext, Snapshot};
use crate::limits::Reservation;
use crate::provider::StreamEvent;
use crate::router::{OpenedStream, Routed};
use crate::tokens;
use crate::types::{ChatChunk, ChatRequest, FinishReason, Usage};

pub type SseSender = mpsc::Sender<Result<Event, Infallible>>;

pub fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn chunk_event(chunk: &ChatChunk) -> Event {
    // Serialising these plain structs cannot fail.
    Event::default().data(serde_json::to_string(chunk).unwrap_or_default())
}

async fn send(tx: &SseSender, event: Event) -> bool {
    tx.send(Ok(event)).await.is_ok()
}

/// Keeps `active_streams` accurate however the pump ends.
struct ActiveStream(IntGauge);

impl ActiveStream {
    fn new(gauge: &IntGauge) -> Self {
        gauge.inc();
        Self(gauge.clone())
    }
}

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.0.dec();
    }
}

enum End {
    Completed {
        finish_reason: FinishReason,
        usage: Option<Usage>,
    },
    Cancelled,
    Failed(ProviderError),
}

pub struct PumpArgs {
    pub app: Arc<App>,
    pub snapshot: Arc<Snapshot>,
    pub ctx: RequestContext,
    pub reservation: Option<Reservation>,
    pub routed: Routed<OpenedStream>,
    /// The (redacted) request as the client sent it; the cache key on completion.
    pub cache_request: Option<ChatRequest>,
    pub prompt_tokens: u64,
    pub include_usage: bool,
    pub tx: SseSender,
}

pub fn channel(capacity: usize) -> (SseSender, Response) {
    let (tx, rx) = mpsc::channel(capacity);
    let response = Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::default())
        .into_response();
    (tx, response)
}

/// Drives one streaming request to its end and records the outcome.
pub async fn run_pump(args: PumpArgs) {
    let PumpArgs {
        app,
        snapshot,
        ctx,
        reservation,
        routed,
        cache_request,
        prompt_tokens,
        include_usage,
        tx,
    } = args;
    let _active = ActiveStream::new(&app.metrics.active_streams);
    let Routed {
        value: OpenedStream { first, rest },
        provider,
        upstream_model,
    } = routed;
    let mut events = futures::stream::once(async move { Ok(first) })
        .chain(rest)
        .boxed();

    let id = format!("chatcmpl-{}", ctx.request_id);
    let created = unix_secs();
    let model = ctx.model.clone();
    let idle = Duration::from_millis(snapshot.config.resilience.stream_idle_timeout_ms);
    let cfg = &snapshot.config.redaction;
    let mut redactor = (cfg.enabled && cfg.responses).then(|| snapshot.redactor.stream());
    let mut emitted = String::new();
    let mut raw_chars = 0usize;

    let end = 'run: {
        if !send(&tx, chunk_event(&ChatChunk::role(&id, created, &model))).await {
            break 'run End::Cancelled;
        }
        loop {
            let next = tokio::select! {
                biased;
                () = tx.closed() => break 'run End::Cancelled,
                next = tokio::time::timeout(idle, events.next()) => next,
            };
            match next {
                Err(_) => break 'run End::Failed(ProviderError::Timeout),
                Ok(None) => {
                    break 'run End::Failed(ProviderError::Protocol(
                        "stream ended before completion",
                    ));
                }
                Ok(Some(Err(e))) => break 'run End::Failed(e),
                Ok(Some(Ok(StreamEvent::Delta(delta)))) => {
                    raw_chars += delta.chars().count();
                    let out = match &mut redactor {
                        Some(r) => r.push(&delta),
                        None => delta,
                    };
                    if !out.is_empty() {
                        emitted.push_str(&out);
                        if !send(
                            &tx,
                            chunk_event(&ChatChunk::content(&id, created, &model, out)),
                        )
                        .await
                        {
                            break 'run End::Cancelled;
                        }
                    }
                }
                Ok(Some(Ok(StreamEvent::Done {
                    finish_reason,
                    usage,
                }))) => {
                    if let Some(r) = &mut redactor {
                        let tail = r.finish();
                        if !tail.is_empty() {
                            emitted.push_str(&tail);
                            if !send(
                                &tx,
                                chunk_event(&ChatChunk::content(&id, created, &model, tail)),
                            )
                            .await
                            {
                                break 'run End::Cancelled;
                            }
                        }
                    }
                    break 'run End::Completed {
                        finish_reason,
                        usage,
                    };
                }
            }
        }
    };
    drop(events);

    let mut ctx = ctx;
    if let Some(r) = &redactor {
        ctx.redactions += u32::try_from(r.redactions()).unwrap_or(u32::MAX);
    }
    app.metrics
        .redactions
        .with_label_values(&["response"])
        .inc_by(redactor.as_ref().map_or(0, |r| r.redactions() as u64));
    let estimated = Usage::new(prompt_tokens, (raw_chars as u64).div_ceil(4));
    let settle = |usage: Usage| {
        if let Some(r) = reservation {
            r.settle(usage.total_tokens);
        }
        let cost = snapshot
            .prices
            .cost_micro_usd(&provider, &upstream_model, usage);
        if cost.is_none() {
            app.metrics.unpriced.with_label_values(&[&ctx.model]).inc();
        }
        cost
    };

    match end {
        End::Completed {
            finish_reason,
            usage,
        } => {
            let usage = usage.unwrap_or(estimated);
            let _ = send(
                &tx,
                chunk_event(&ChatChunk::finish(
                    &id,
                    created,
                    &model,
                    finish_reason.clone(),
                )),
            )
            .await;
            if include_usage {
                let _ = send(
                    &tx,
                    chunk_event(&ChatChunk::usage(&id, created, &model, usage)),
                )
                .await;
            }
            let _ = send(&tx, Event::default().data("[DONE]")).await;
            let cost = settle(usage);
            if let Some(req) = &cache_request {
                snapshot.cache.store(
                    &ctx.tenant,
                    req,
                    CachedCompletion {
                        text: emitted,
                        finish_reason,
                        usage,
                    },
                );
            }
            app.finish(
                &ctx,
                Outcome {
                    label: "ok",
                    http_status: 200,
                    provider: Some(provider),
                    upstream_model: Some(upstream_model),
                    cache: None,
                    usage,
                    cost_micro_usd: cost,
                    error: None,
                },
            );
        }
        End::Cancelled => {
            app.metrics.client_cancellations.inc();
            let cost = settle(estimated);
            app.finish(
                &ctx,
                Outcome {
                    label: "client_cancelled",
                    http_status: 499,
                    provider: Some(provider),
                    upstream_model: Some(upstream_model),
                    cache: None,
                    usage: estimated,
                    cost_micro_usd: cost,
                    error: Some("client disconnected before the stream finished".into()),
                },
            );
        }
        End::Failed(error) => {
            tracing::warn!(error = %error.audit_detail(), provider = %provider, "upstream failed mid-stream");
            let body = ApiError::upstream(&error).body();
            let _ = send(&tx, Event::default().data(body.to_string())).await;
            let cost = settle(estimated);
            app.finish(
                &ctx,
                Outcome {
                    label: "stream_error",
                    http_status: 200,
                    provider: Some(provider),
                    upstream_model: Some(upstream_model),
                    cache: None,
                    usage: estimated,
                    cost_micro_usd: cost,
                    error: Some(error.audit_detail()),
                },
            );
        }
    }
}

/// Replays a cached completion as an SSE stream, word by word.
pub fn replay(
    id: &str,
    created: u64,
    model: &str,
    cached: &CachedCompletion,
    include_usage: bool,
) -> Response {
    let mut events = vec![chunk_event(&ChatChunk::role(id, created, model))];
    events.extend(
        cached
            .text
            .split_inclusive(' ')
            .map(|piece| chunk_event(&ChatChunk::content(id, created, model, piece.to_owned()))),
    );
    events.push(chunk_event(&ChatChunk::finish(
        id,
        created,
        model,
        cached.finish_reason.clone(),
    )));
    if include_usage {
        events.push(chunk_event(&ChatChunk::usage(
            id,
            created,
            model,
            cached.usage,
        )));
    }
    events.push(Event::default().data("[DONE]"));
    Sse::new(futures::stream::iter(
        events.into_iter().map(Ok::<_, Infallible>),
    ))
    .into_response()
}

/// Estimated prompt tokens for a request.
pub fn prompt_estimate(req: &ChatRequest) -> u64 {
    tokens::estimate_messages(&req.messages)
}
