//! Resilient request execution: retry with jitter, circuit breaking, failover and
//! hedging, applied uniformly to every provider adapter.
//!
//! For a model with routes `[r0, r1, r2]` the chain is walked in order:
//!
//! 1. Each route gets up to `max_attempts` tries. Retryable errors (timeouts, 429, 5xx,
//!    connection trouble) back off with full jitter; client-fault errors (400, 404, 413,
//!    422) abort the whole request immediately, since another provider would reject the
//!    same input.
//! 2. Every attempt must first obtain a circuit-breaker permit. An open breaker skips
//!    the route without touching the network.
//! 3. When a route exhausts its attempts the next route is tried (a *failover*).
//! 4. With `hedge_after_ms` set, if the current route has not answered in that time the
//!    next route is started in parallel; the first success wins and the loser is
//!    dropped, which cancels its in-flight HTTP request. A hedge that loses is not
//!    billed because only the winner's usage is recorded.
//!
//! The same machinery drives streaming: an "attempt" there means *open the stream and
//! receive its first event*. After the first event the response is committed to that
//! provider and later failures surface as stream errors rather than failovers, since
//! tokens have already reached the client.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::future::BoxFuture;
use tokio::time::Instant;

use crate::error::ProviderError;
use crate::gateway::{App, ModelRoute, Route, Snapshot};
use crate::provider::{Completion, EventStream, Provider, StreamEvent};
use crate::types::ChatRequest;

/// A value together with the route that produced it.
#[derive(Debug)]
pub struct Routed<T> {
    pub value: T,
    pub provider: String,
    pub upstream_model: String,
}

/// A stream whose first event has already arrived.
pub struct OpenedStream {
    pub first: StreamEvent,
    pub rest: EventStream,
}

type Call<'a, T> = &'a (
        dyn Fn(Arc<dyn Provider>, ChatRequest) -> BoxFuture<'static, Result<T, ProviderError>>
            + Send
            + Sync
    );

pub struct Executor<'a> {
    app: &'a App,
    snapshot: &'a Snapshot,
}

impl<'a> Executor<'a> {
    pub fn new(app: &'a App, snapshot: &'a Snapshot) -> Self {
        Self { app, snapshot }
    }

    pub async fn complete(
        &self,
        model: &ModelRoute,
        req: &ChatRequest,
    ) -> Result<Routed<Completion>, ProviderError> {
        let call = |provider: Arc<dyn Provider>, req: ChatRequest| -> BoxFuture<'static, _> {
            Box::pin(async move { provider.complete(&req).await })
        };
        self.run_chain(model, req, &call).await
    }

    pub async fn open_stream(
        &self,
        model: &ModelRoute,
        req: &ChatRequest,
    ) -> Result<Routed<OpenedStream>, ProviderError> {
        let idle = Duration::from_millis(self.snapshot.config.resilience.stream_idle_timeout_ms);
        let call = move |provider: Arc<dyn Provider>, req: ChatRequest| -> BoxFuture<'static, _> {
            Box::pin(async move {
                let mut rest = provider.stream(&req).await?;
                match tokio::time::timeout(idle, rest.next()).await {
                    Err(_) => Err(ProviderError::Timeout),
                    Ok(None) => Err(ProviderError::Protocol("stream closed before any event")),
                    Ok(Some(Err(e))) => Err(e),
                    Ok(Some(Ok(first))) => Ok(OpenedStream { first, rest }),
                }
            })
        };
        self.run_chain(model, req, &call).await
    }

    async fn run_chain<T>(
        &self,
        model: &ModelRoute,
        req: &ChatRequest,
        call: Call<'_, T>,
    ) -> Result<Routed<T>, ProviderError> {
        let routes = &model.routes;
        let mut last_error: Option<ProviderError> = None;
        let mut i = 0;
        while i < routes.len() {
            let hedge = model.hedge_after.filter(|_| i + 1 < routes.len());
            let step = match hedge {
                None => self.single(&routes[i], req, call).await,
                Some(delay) => {
                    self.hedged(&model.name, &routes[i], &routes[i + 1], delay, req, call)
                        .await
                }
            };
            match step {
                Ok(routed) => return Ok(routed),
                Err(StepError::Fatal(e)) => return Err(e),
                Err(StepError::Exhausted { error, consumed }) => {
                    last_error = Some(error);
                    i += consumed;
                    if i < routes.len() {
                        self.app
                            .metrics
                            .failovers
                            .with_label_values(&[&model.name])
                            .inc();
                    }
                }
            }
        }
        Err(last_error.unwrap_or(ProviderError::Protocol("model has no routes")))
    }

    async fn single<T>(
        &self,
        route: &Route,
        req: &ChatRequest,
        call: Call<'_, T>,
    ) -> Result<Routed<T>, StepError> {
        self.attempt_route(route, req, call)
            .await
            .map_err(StepError::from_error)
    }

    /// Runs `primary`; if it has not finished after `delay`, races `secondary` against it.
    async fn hedged<T>(
        &self,
        model: &str,
        primary_route: &Route,
        secondary_route: &Route,
        delay: Duration,
        req: &ChatRequest,
        call: Call<'_, T>,
    ) -> Result<Routed<T>, StepError> {
        let primary = self.attempt_route(primary_route, req, call);
        tokio::pin!(primary);
        tokio::select! {
            result = &mut primary => {
                return match result {
                    Ok(v) => Ok(v),
                    Err(e) => Err(StepError::from_error(e)),
                };
            }
            () = tokio::time::sleep(delay) => {}
        }

        self.app.metrics.hedges.with_label_values(&[model]).inc();
        let secondary = self.attempt_route(secondary_route, req, call);
        tokio::pin!(secondary);
        let win = |winner: &str| {
            self.app
                .metrics
                .hedge_wins
                .with_label_values(&[model, winner])
                .inc()
        };
        tokio::select! {
            result = &mut primary => match result {
                Ok(v) => { win("primary"); Ok(v) }
                Err(e) if e.is_client_fault() => Err(StepError::Fatal(e)),
                Err(first) => match secondary.await {
                    Ok(v) => { win("hedge"); Ok(v) }
                    Err(e) if e.is_client_fault() => Err(StepError::Fatal(e)),
                    Err(_) => Err(StepError::Exhausted { error: first, consumed: 2 }),
                },
            },
            result = &mut secondary => match result {
                Ok(v) => { win("hedge"); Ok(v) }
                Err(e) if e.is_client_fault() => Err(StepError::Fatal(e)),
                Err(second) => match primary.await {
                    Ok(v) => { win("primary"); Ok(v) }
                    Err(e) if e.is_client_fault() => Err(StepError::Fatal(e)),
                    Err(_) => Err(StepError::Exhausted { error: second, consumed: 2 }),
                },
            },
        }
    }

    /// Up to `max_attempts` calls to one route, guarded by its circuit breaker.
    async fn attempt_route<T>(
        &self,
        route: &Route,
        req: &ChatRequest,
        call: Call<'_, T>,
    ) -> Result<Routed<T>, ProviderError> {
        let metrics = &self.app.metrics;
        let provider = self
            .snapshot
            .providers
            .get(&route.provider)
            .cloned()
            .ok_or(ProviderError::Protocol("provider is not configured"))?;
        let breaker = self
            .snapshot
            .breakers
            .get(&route.provider)
            .cloned()
            .ok_or(ProviderError::Protocol("provider has no breaker"))?;
        let upstream_req = req.with_model(&route.model);
        let policy = self.snapshot.retry;
        let mut attempt = 1;
        loop {
            let permit = breaker.acquire().map_err(|_| {
                metrics
                    .provider_calls
                    .with_label_values(&[&route.provider, "circuit_open"])
                    .inc();
                ProviderError::CircuitOpen(route.provider.clone())
            })?;
            let started = Instant::now();
            let result = call(Arc::clone(&provider), upstream_req.clone()).await;
            metrics
                .provider_seconds
                .with_label_values(&[&route.provider])
                .observe(started.elapsed().as_secs_f64());
            let gauge = metrics.breaker_state.with_label_values(&[&route.provider]);
            match result {
                Ok(value) => {
                    permit.success();
                    gauge.set(breaker.state().as_gauge());
                    metrics
                        .provider_calls
                        .with_label_values(&[&route.provider, "ok"])
                        .inc();
                    return Ok(Routed {
                        value,
                        provider: route.provider.clone(),
                        upstream_model: route.model.clone(),
                    });
                }
                Err(e) => {
                    metrics
                        .provider_calls
                        .with_label_values(&[&route.provider, e.label()])
                        .inc();
                    if e.is_client_fault() {
                        // The provider answered correctly; the request was bad.
                        permit.success();
                        return Err(e);
                    }
                    permit.failure();
                    gauge.set(breaker.state().as_gauge());
                    if !e.is_retryable() || attempt >= policy.max_attempts {
                        return Err(e);
                    }
                    metrics.retries.with_label_values(&[&route.provider]).inc();
                    tokio::time::sleep(policy.next_delay(attempt, e.retry_after())).await;
                    attempt += 1;
                }
            }
        }
    }
}

enum StepError {
    /// Do not try anything else (the request itself is bad).
    Fatal(ProviderError),
    /// This step failed; continue with the route after the `consumed` ones used.
    Exhausted {
        error: ProviderError,
        consumed: usize,
    },
}

impl StepError {
    fn from_error(e: ProviderError) -> Self {
        if e.is_client_fault() {
            Self::Fatal(e)
        } else {
            Self::Exhausted {
                error: e,
                consumed: 1,
            }
        }
    }
}
