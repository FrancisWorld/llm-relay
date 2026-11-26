//! Prometheus metrics. Label sets are bounded by configuration (tenants, models,
//! providers) or by small closed enums, never by request content.

use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry, TextEncoder,
};

pub struct Metrics {
    registry: Registry,
    pub requests: IntCounterVec,
    pub request_seconds: HistogramVec,
    pub provider_calls: IntCounterVec,
    pub provider_seconds: HistogramVec,
    pub retries: IntCounterVec,
    pub failovers: IntCounterVec,
    pub hedges: IntCounterVec,
    pub hedge_wins: IntCounterVec,
    pub breaker_state: IntGaugeVec,
    pub tokens: IntCounterVec,
    pub cost_micro_usd: IntCounterVec,
    pub unpriced: IntCounterVec,
    pub cache: IntCounterVec,
    pub redactions: IntCounterVec,
    pub injection: IntCounterVec,
    pub active_streams: IntGauge,
    pub client_cancellations: IntCounter,
    pub audit_written: IntCounter,
    pub audit_dropped: IntCounter,
    pub config_reloads: IntCounterVec,
}

fn counter(registry: &Registry, name: &str, help: &str, labels: &[&str]) -> IntCounterVec {
    let c = IntCounterVec::new(Opts::new(name, help), labels).expect("valid metric definition");
    registry
        .register(Box::new(c.clone()))
        .expect("unique metric name");
    c
}

fn histogram(registry: &Registry, name: &str, help: &str, labels: &[&str]) -> HistogramVec {
    let opts = HistogramOpts::new(name, help).buckets(vec![
        0.005, 0.025, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
    ]);
    let h = HistogramVec::new(opts, labels).expect("valid metric definition");
    registry
        .register(Box::new(h.clone()))
        .expect("unique metric name");
    h
}

impl Metrics {
    pub fn new() -> Self {
        let r = Registry::new_custom(Some("llm_relay".into()), None).expect("valid prefix");
        let gauge_vec = |name: &str, help: &str, labels: &[&str]| {
            let g =
                IntGaugeVec::new(Opts::new(name, help), labels).expect("valid metric definition");
            r.register(Box::new(g.clone())).expect("unique metric name");
            g
        };
        let gauge = |name: &str, help: &str| {
            let g = IntGauge::new(name, help).expect("valid metric definition");
            r.register(Box::new(g.clone())).expect("unique metric name");
            g
        };
        let plain = |name: &str, help: &str| {
            let c = IntCounter::new(name, help).expect("valid metric definition");
            r.register(Box::new(c.clone())).expect("unique metric name");
            c
        };
        Self {
            requests: counter(
                &r,
                "requests_total",
                "Chat completion requests by outcome.",
                &["tenant", "model", "outcome"],
            ),
            request_seconds: histogram(
                &r,
                "request_duration_seconds",
                "End-to-end request latency.",
                &["model", "stream"],
            ),
            provider_calls: counter(
                &r,
                "provider_calls_total",
                "Upstream attempts by result.",
                &["provider", "result"],
            ),
            provider_seconds: histogram(
                &r,
                "provider_call_duration_seconds",
                "Latency of individual upstream attempts.",
                &["provider"],
            ),
            retries: counter(
                &r,
                "retries_total",
                "Retries against the same provider.",
                &["provider"],
            ),
            failovers: counter(
                &r,
                "failovers_total",
                "Requests that moved to the next route.",
                &["model"],
            ),
            hedges: counter(&r, "hedges_total", "Hedge requests launched.", &["model"]),
            hedge_wins: counter(
                &r,
                "hedge_wins_total",
                "Which side of a hedge answered first.",
                &["model", "winner"],
            ),
            breaker_state: gauge_vec(
                "circuit_breaker_state",
                "0 closed, 1 half-open, 2 open.",
                &["provider"],
            ),
            tokens: counter(&r, "tokens_total", "Tokens consumed.", &["tenant", "kind"]),
            cost_micro_usd: counter(
                &r,
                "cost_micro_usd_total",
                "Cost in micro-USD from the price file.",
                &["tenant", "model"],
            ),
            unpriced: counter(
                &r,
                "unpriced_requests_total",
                "Served requests with no configured price.",
                &["model"],
            ),
            cache: counter(
                &r,
                "cache_requests_total",
                "Cache lookups by result.",
                &["result"],
            ),
            redactions: counter(
                &r,
                "redactions_total",
                "PII spans redacted.",
                &["direction"],
            ),
            injection: counter(
                &r,
                "injection_detections_total",
                "Prompt-injection detections by action.",
                &["tenant", "action"],
            ),
            active_streams: gauge("active_streams", "Streaming responses in flight."),
            client_cancellations: plain(
                "client_cancellations_total",
                "Streams abandoned by the client.",
            ),
            audit_written: plain("audit_records_written_total", "Audit records persisted."),
            audit_dropped: plain(
                "audit_records_dropped_total",
                "Audit records dropped because the queue was full.",
            ),
            config_reloads: counter(
                &r,
                "config_reloads_total",
                "Hot reload attempts by result.",
                &["result"],
            ),
            registry: r,
        }
    }

    /// Prometheus text exposition format.
    pub fn render(&self) -> String {
        let mut buf = Vec::new();
        if TextEncoder::new()
            .encode(&self.registry.gather(), &mut buf)
            .is_err()
        {
            return String::new();
        }
        String::from_utf8(buf).unwrap_or_default()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prefixed_series() {
        let m = Metrics::new();
        m.requests.with_label_values(&["t", "m", "ok"]).inc();
        m.active_streams.inc();
        m.breaker_state.with_label_values(&["p"]).set(2);
        let text = m.render();
        assert!(
            text.contains("llm_relay_requests_total{model=\"m\",outcome=\"ok\",tenant=\"t\"} 1"),
            "{text}"
        );
        assert!(text.contains("llm_relay_active_streams 1"));
        assert!(text.contains("llm_relay_circuit_breaker_state{provider=\"p\"} 2"));
    }
}
