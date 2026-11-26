//! `POST /v1/chat/completions`.
//!
//! The request pipeline, in order: authenticate, rate-limit, validate, authorise the
//! model, score for prompt injection, redact PII, consult the cache, reserve token
//! budget, route upstream (retry / failover / hedge), redact the reply, settle the
//! budget, store in cache, audit. Every exit path records an audit row and metrics.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use tracing::{Instrument, field, info_span};
use tracing_opentelemetry::OpenTelemetrySpanExt;

use super::auth::authenticate;
use super::request_id;
use super::stream::{self, PumpArgs, prompt_estimate, unix_secs};
use crate::cache::{CachedCompletion, HitKind};
use crate::config::{InjectionMode, TenantConfig};
use crate::error::{ApiError, ProviderError};
use crate::gateway::{App, Outcome, RequestContext, Snapshot};
use crate::guard;
use crate::hashing::sha256_hex;
use crate::limits::Reservation;
use crate::pricing::format_usd;
use crate::provider::Completion;
use crate::router::{Executor, Routed};
use crate::telemetry;
use crate::tokens;
use crate::types::{
    ChatRequest, ChatResponse, Choice, FinishReason, RequestLimits, ResponseMessage, Usage,
    WireChatRequest,
};

pub async fn chat_completions(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let snapshot = app.snapshot();
    let tenant = match authenticate(&snapshot, &headers) {
        Ok(t) => t,
        Err(e) => {
            app.metrics
                .requests
                .with_label_values(&["-", "-", e.outcome()])
                .inc();
            return e.into_response();
        }
    };
    let id = request_id(&headers);
    let span =
        info_span!("chat_completion", request_id = %id, tenant = %tenant.id, model = field::Empty);
    let _ = span.set_parent(telemetry::parent_context(&headers));
    handle(app, snapshot, tenant, id, body)
        .instrument(span)
        .await
}

async fn handle(
    app: Arc<App>,
    snapshot: Arc<Snapshot>,
    tenant: Arc<TenantConfig>,
    id: String,
    body: Bytes,
) -> Response {
    let mut ctx = RequestContext::new(id.clone(), tenant.id.clone(), telemetry::current_trace_id());
    match pipeline(&app, &snapshot, &tenant, &mut ctx, &body).await {
        Ok(response) => response,
        Err(e) => {
            tracing::info!(
                code = e.code,
                status = e.status.as_u16(),
                "request rejected"
            );
            app.finish(
                &ctx,
                Outcome::failed(e.outcome(), e.status.as_u16(), e.message.clone()),
            );
            let mut response = e.into_response();
            set_header(response.headers_mut(), "x-request-id", &id);
            response
        }
    }
}

fn set_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), v);
    }
}

/// Response headers describing what the gateway did.
fn meta_headers(
    ctx: &RequestContext,
    provider: Option<&str>,
    cache: &str,
    cost: Option<u64>,
) -> HeaderMap {
    let mut h = HeaderMap::new();
    set_header(&mut h, "x-request-id", &ctx.request_id);
    set_header(&mut h, "x-relay-cache", cache);
    if let Some(p) = provider {
        set_header(&mut h, "x-relay-provider", p);
    }
    if ctx.injection.score > 0 {
        set_header(
            &mut h,
            "x-relay-injection-score",
            &ctx.injection.score.to_string(),
        );
    }
    if let Some(c) = cost {
        set_header(&mut h, "x-relay-cost-usd", &format_usd(c));
    }
    h
}

async fn pipeline(
    app: &Arc<App>,
    snap: &Arc<Snapshot>,
    tenant: &Arc<TenantConfig>,
    ctx: &mut RequestContext,
    body: &[u8],
) -> Result<Response, ApiError> {
    let server = &snap.config.server;
    let limits = snap.limits.get(&tenant.id);

    if let Some(rate) = limits.as_ref().and_then(|l| l.rate.as_ref()) {
        rate.try_acquire().map_err(ApiError::rate_limited)?;
    }

    let wire: WireChatRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::invalid(format!("invalid JSON body: {e}")))?;
    let mut req = ChatRequest::from_wire(
        wire,
        RequestLimits {
            max_messages: server.max_messages,
            max_prompt_chars: server.max_prompt_chars,
        },
    )?;
    ctx.model = req.model.clone();
    ctx.stream = req.stream;
    tracing::Span::current().record("model", req.model.as_str());

    let model = snap.models.get(&req.model).cloned().ok_or_else(|| {
        ApiError::not_found(
            "model_not_found",
            format!("model `{}` does not exist", req.model),
        )
    })?;
    if !tenant.allowed_models.is_empty() && !tenant.allowed_models.contains(&req.model) {
        return Err(ApiError::forbidden(
            "model_not_allowed",
            format!("this tenant may not use `{}`", req.model),
        ));
    }

    let injection = &snap.config.injection;
    if injection.mode != InjectionMode::Off {
        ctx.injection = guard::assess(&req.messages);
        let flagged = ctx.injection.score >= injection.threshold;
        if flagged || ctx.injection.score > 0 {
            let action = match (flagged, injection.mode) {
                (true, InjectionMode::Block) => "blocked",
                (true, _) => "flagged",
                (false, _) => "noted",
            };
            app.metrics
                .injection
                .with_label_values(&[&tenant.id, action])
                .inc();
            tracing::warn!(score = ctx.injection.score, rules = ?ctx.injection.rules, action, "prompt-injection heuristics fired");
        }
        if flagged && injection.mode == InjectionMode::Block {
            return Err(ApiError::injection_blocked(ctx.injection.score));
        }
    }

    let redaction = &snap.config.redaction;
    if redaction.enabled && redaction.requests {
        let mut total = 0usize;
        for m in &mut req.messages {
            let (text, n) = snap.redactor.redact(&m.content);
            m.content = text;
            total += n;
        }
        ctx.redactions += u32::try_from(total).unwrap_or(u32::MAX);
        app.metrics
            .redactions
            .with_label_values(&["request"])
            .inc_by(total as u64);
    }
    ctx.request_sha256 = fingerprint(&req);

    let cacheable = snap.cache.is_cacheable(&req);
    if cacheable {
        if let Some((hit, kind)) = snap.cache.lookup(&tenant.id, &req) {
            return Ok(serve_cached(app, ctx, &req, hit, kind));
        }
        app.metrics.cache.with_label_values(&["miss"]).inc();
    } else {
        app.metrics.cache.with_label_values(&["bypass"]).inc();
    }

    let max_tokens = req.max_tokens.unwrap_or(server.default_max_tokens);
    let prompt_tokens = prompt_estimate(&req);
    let reservation = match limits.as_ref().and_then(|l| l.budget.as_ref()) {
        Some(budget) => Some(budget.try_reserve(prompt_tokens + u64::from(max_tokens)).map_err(|e| {
            let message = if e.exceeds_window {
                format!(
                    "request needs up to {} tokens but the budget window only allows {}",
                    e.requested, e.limit
                )
            } else {
                format!("token budget exhausted: {} tokens remain of {}, request needs up to {}", e.remaining, e.limit, e.requested)
            };
            ApiError::budget_exceeded(e.retry_after, message)
        })?),
        None => None,
    };

    // The effective cap is what upstream sees and what was reserved, so a provider that
    // honours `max_tokens` can never overshoot the reservation.
    let mut upstream = req.clone();
    upstream.max_tokens = Some(max_tokens);
    let cache_request = cacheable.then(|| req.clone());
    let timeout = Duration::from_secs(server.request_timeout_secs);
    let executor = Executor::new(app, snap);

    if req.stream {
        let routed = tokio::time::timeout(timeout, executor.open_stream(&model, &upstream))
            .await
            .map_err(|_| upstream_failure(&ProviderError::Timeout))?
            .map_err(|e| upstream_failure(&e))?;
        let provider = routed.provider.clone();
        let headers = meta_headers(
            ctx,
            Some(&provider),
            if cacheable { "miss" } else { "bypass" },
            None,
        );
        let (tx, mut response) = stream::channel(server.stream_buffer);
        response.headers_mut().extend(headers);
        let args = PumpArgs {
            app: Arc::clone(app),
            snapshot: Arc::clone(snap),
            ctx: ctx.clone(),
            reservation,
            routed,
            cache_request,
            prompt_tokens,
            include_usage: req.include_usage,
            tx,
        };
        tokio::spawn(stream::run_pump(args).instrument(tracing::Span::current()));
        return Ok(response);
    }

    let routed = tokio::time::timeout(timeout, executor.complete(&model, &upstream))
        .await
        .map_err(|_| upstream_failure(&ProviderError::Timeout))?
        .map_err(|e| upstream_failure(&e))?;
    Ok(finish_complete(
        app,
        snap,
        ctx,
        cache_request,
        prompt_tokens,
        reservation,
        routed,
    ))
}

fn upstream_failure(e: &ProviderError) -> ApiError {
    tracing::warn!(error = %e, "upstream request failed");
    ApiError::upstream(e)
}

fn fingerprint(req: &ChatRequest) -> String {
    let canonical = serde_json::json!({
        "model": req.model,
        "messages": req.messages,
        "max_tokens": req.max_tokens,
        "temperature": req.temperature,
        "top_p": req.top_p,
        "stop": req.stop,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

fn completion_body(
    ctx: &RequestContext,
    text: String,
    finish_reason: FinishReason,
    usage: Usage,
) -> ChatResponse {
    ChatResponse {
        id: format!("chatcmpl-{}", ctx.request_id),
        object: "chat.completion",
        created: unix_secs(),
        model: ctx.model.clone(),
        choices: vec![Choice {
            index: 0,
            message: ResponseMessage {
                role: "assistant",
                content: text,
            },
            finish_reason,
        }],
        usage,
    }
}

fn serve_cached(
    app: &App,
    ctx: &RequestContext,
    req: &ChatRequest,
    hit: CachedCompletion,
    kind: HitKind,
) -> Response {
    let label = match kind {
        HitKind::Exact => "exact",
        HitKind::Semantic(_) => "semantic",
    };
    app.metrics.cache.with_label_values(&[label]).inc();
    app.finish(
        ctx,
        Outcome {
            label: "cache_hit",
            http_status: 200,
            provider: None,
            upstream_model: None,
            cache: Some(label),
            usage: Usage::default(),
            cost_micro_usd: Some(0),
            error: None,
        },
    );
    let mut response = if req.stream {
        let id = format!("chatcmpl-{}", ctx.request_id);
        stream::replay(&id, unix_secs(), &ctx.model, &hit, req.include_usage)
    } else {
        Json(completion_body(ctx, hit.text, hit.finish_reason, hit.usage)).into_response()
    };
    response
        .headers_mut()
        .extend(meta_headers(ctx, None, label, Some(0)));
    response
}

fn finish_complete(
    app: &App,
    snap: &Snapshot,
    ctx: &mut RequestContext,
    cache_request: Option<ChatRequest>,
    prompt_tokens: u64,
    reservation: Option<Reservation>,
    routed: Routed<Completion>,
) -> Response {
    let Routed {
        value:
            Completion {
                text,
                finish_reason,
                usage,
            },
        provider,
        upstream_model,
    } = routed;
    let usage = usage.unwrap_or_else(|| Usage::new(prompt_tokens, tokens::estimate_text(&text)));
    let redaction = &snap.config.redaction;
    let text = if redaction.enabled && redaction.responses {
        let (clean, n) = snap.redactor.redact(&text);
        ctx.redactions += u32::try_from(n).unwrap_or(u32::MAX);
        app.metrics
            .redactions
            .with_label_values(&["response"])
            .inc_by(n as u64);
        clean
    } else {
        text
    };
    if let Some(r) = reservation {
        r.settle(usage.total_tokens);
    }
    let cost = snap
        .prices
        .cost_micro_usd(&provider, &upstream_model, usage);
    if cost.is_none() {
        app.metrics.unpriced.with_label_values(&[&ctx.model]).inc();
    }
    if let Some(req) = &cache_request {
        snap.cache.store(
            &ctx.tenant,
            req,
            CachedCompletion {
                text: text.clone(),
                finish_reason: finish_reason.clone(),
                usage,
            },
        );
    }
    app.finish(
        ctx,
        Outcome {
            label: "ok",
            http_status: 200,
            provider: Some(provider.clone()),
            upstream_model: Some(upstream_model),
            cache: None,
            usage,
            cost_micro_usd: cost,
            error: None,
        },
    );
    let mut response = Json(completion_body(ctx, text, finish_reason, usage)).into_response();
    let cache_state = if cache_request.is_some() {
        "miss"
    } else {
        "bypass"
    };
    response
        .headers_mut()
        .extend(meta_headers(ctx, Some(&provider), cache_state, cost));
    response
}
