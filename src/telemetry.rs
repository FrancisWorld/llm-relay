//! Tracing, OpenTelemetry export and W3C trace-context propagation.
//!
//! Spans are created with the `tracing` macros and bridged to OpenTelemetry. The SDK
//! tracer provider is always installed, so every request has a valid trace id (used in
//! the audit log and forwarded upstream as `traceparent`), but spans only leave the
//! process when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, in which case they are exported
//! over OTLP/HTTP. Incoming `traceparent` headers become the parent of the request span.

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use opentelemetry::Context;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::{TraceContextExt, TracerProvider as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Keeps the tracer provider alive; flushes pending spans on [`Telemetry::shutdown`].
pub struct Telemetry {
    provider: SdkTracerProvider,
}

#[derive(Debug, Clone, Copy)]
pub struct TelemetryOptions {
    /// Emit logs as JSON lines instead of human-readable text.
    pub json_logs: bool,
    /// Print logs at all (tests turn this off).
    pub logs: bool,
}

impl Telemetry {
    /// Installs the global subscriber. Fails if one is already installed.
    pub fn install(options: TelemetryOptions) -> anyhow::Result<Self> {
        let mut builder = SdkTracerProvider::builder()
            .with_resource(Resource::builder().with_service_name("llm-relay").build());
        if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some() {
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .build()?;
            builder = builder.with_batch_exporter(exporter);
        }
        let provider = builder.build();
        let tracer = provider.tracer("llm-relay");
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let registry = tracing_subscriber::registry()
            .with(filter)
            .with(tracing_opentelemetry::layer().with_tracer(tracer));
        match (options.logs, options.json_logs) {
            (false, _) => registry.try_init()?,
            (true, true) => registry
                .with(tracing_subscriber::fmt::layer().json())
                .try_init()?,
            (true, false) => registry.with(tracing_subscriber::fmt::layer()).try_init()?,
        }
        Ok(Self { provider })
    }

    /// Flushes and stops the span exporter.
    pub fn shutdown(&self) {
        if let Err(e) = self.provider.shutdown() {
            tracing::warn!(error = %e, "telemetry shutdown did not complete cleanly");
        }
    }
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeaderInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(key), HeaderValue::from_str(&value)) {
            self.0.insert(name, value);
        }
    }
}

/// Trace context carried by incoming request headers (empty if none or malformed).
pub fn parent_context(headers: &HeaderMap) -> Context {
    TraceContextPropagator::new().extract(&HeaderExtractor(headers))
}

/// Adds `traceparent` (and `tracestate`) for the current span to outgoing headers.
pub fn inject_current(headers: &mut HeaderMap) {
    let cx = Span::current().context();
    TraceContextPropagator::new().inject_context(&cx, &mut HeaderInjector(headers));
}

/// Trace id of the current span as 32 hex characters, if it has a valid one.
pub fn current_trace_id() -> Option<String> {
    let cx = Span::current().context();
    let span = cx.span();
    let sc = span.span_context();
    sc.is_valid().then(|| sc.trace_id().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_remote_parent_from_traceparent() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let cx = parent_context(&headers);
        assert_eq!(
            cx.span().span_context().trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert!(
            !parent_context(&HeaderMap::new())
                .span()
                .span_context()
                .is_valid()
        );
    }

    #[test]
    fn injector_ignores_invalid_headers_and_extractor_lists_keys() {
        let mut headers = HeaderMap::new();
        HeaderInjector(&mut headers).set("traceparent", "00-aa-bb-01".into());
        HeaderInjector(&mut headers).set("bad header name", "x".into());
        assert_eq!(headers.len(), 1);
        let ex = HeaderExtractor(&headers);
        assert_eq!(ex.keys(), vec!["traceparent"]);
        assert_eq!(ex.get("traceparent"), Some("00-aa-bb-01"));
    }
}
