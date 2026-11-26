//! Retry, failover, circuit breaking, hedging and trace propagation against wiremock
//! servers that speak the OpenAI protocol through the real HTTP adapter.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use llm_relay::pricing::PriceTable;
use llm_relay::provider::openai::OpenAiProvider;
use llm_relay::provider::{Provider, ProviderMap};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn completion(text: &str) -> Value {
    json!({"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}],
           "usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}})
}

fn ok(text: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(completion(text))
}

fn sse(chunks: &[&str]) -> ResponseTemplate {
    let mut body = String::new();
    for c in chunks {
        body.push_str(&format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":{}}}}}]}}\n\n",
            serde_json::to_string(c).unwrap()
        ));
    }
    body.push_str("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n");
    body.push_str("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n");
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/event-stream")
        .set_body_string(body)
}

fn provider(name: &str, server: &MockServer) -> Arc<dyn Provider> {
    Arc::new(
        OpenAiProvider::new(
            name.into(),
            &server.uri(),
            Some("replace-me".into()),
            Duration::from_secs(5),
            true,
        )
        .unwrap(),
    )
}

fn overrides(a: &MockServer, b: &MockServer) -> ProviderMap {
    let mut m = ProviderMap::new();
    m.insert("primary".into(), provider("primary", a));
    m.insert("secondary".into(), provider("secondary", b));
    m
}

/// Config with two providers (replaced by the wiremock adapters) behind one model.
fn two_provider_config(audit: &std::path::Path, model_extra: &str, tail: &str) -> String {
    let base = config_text(audit, "", "");
    format!(
        r#"{base}
[[providers]]
name = "primary"
kind = "mock"
[[providers]]
name = "secondary"
kind = "mock"
[[models]]
name = "resilient"
{model_extra}
routes = [{{ provider = "primary", model = "up-a" }}, {{ provider = "secondary", model = "up-b" }}]
{tail}
"#
    )
}

async fn ask(s: &TestServer) -> reqwest::Response {
    s.post(
        ACME_KEY,
        &json!({"model":"resilient","messages":[{"role":"user","content":"hi"}]}),
    )
    .await
}

async fn requests_to(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

#[tokio::test]
async fn fails_over_to_the_next_provider_after_exhausting_retries() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ok("from secondary"))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;

    let r = ask(&s).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-relay-provider"], "secondary");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "from secondary");
    assert_eq!(
        requests_to(&a).await,
        3,
        "max_attempts retries on the failing route"
    );
    assert_eq!(requests_to(&b).await, 1);

    let rows = s.audit().await;
    assert_eq!(rows[0].record.provider.as_deref(), Some("secondary"));
    assert_eq!(rows[0].record.upstream_model.as_deref(), Some("up-b"));
    let m = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m.contains("llm_relay_failovers_total{model=\"resilient\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("llm_relay_retries_total{provider=\"primary\"} 2"),
        "{m}"
    );
    s.stop().await;
}

#[tokio::test]
async fn retries_the_same_provider_and_honours_retry_after() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "1"))
        .up_to_n_times(1)
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("recovered"))
        .mount(&a)
        .await;
    let s = TestServer::start_with(
        |p| {
            two_provider_config(
                p,
                "",
                "[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 300\n",
            )
            .replace("[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 20\n", "")
        },
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let started = Instant::now();
    let r = ask(&s).await;
    assert_eq!(r.headers()["x-relay-provider"], "primary");
    assert!(
        started.elapsed() >= Duration::from_millis(290),
        "Retry-After (capped at max_delay) is a floor: {:?}",
        started.elapsed()
    );
    assert_eq!(requests_to(&a).await, 2);
    assert_eq!(requests_to(&b).await, 0);
    s.stop().await;
}

#[tokio::test]
async fn client_faults_are_not_retried_or_failed_over() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_string("bad prompt"))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("never"))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let r = ask(&s).await;
    assert_eq!(r.status(), 502);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "upstream_rejected_request");
    assert!(
        !v.to_string().contains("bad prompt"),
        "upstream bodies are not echoed to clients"
    );
    assert_eq!(requests_to(&a).await, 1);
    assert_eq!(requests_to(&b).await, 0);
    s.stop().await;
}

#[tokio::test]
async fn all_routes_failing_yields_a_gateway_error_and_refunds_the_budget() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    for srv in [&a, &b] {
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(srv)
            .await;
    }
    let s = TestServer::start_with(
        |p| {
            let mut t = two_provider_config(p, "", "");
            t = t.replace(
                "api_key_sha256 = ",
                "budget = { tokens = 5000, window_secs = 3600 }\napi_key_sha256 = ",
            );
            t
        },
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let r = ask(&s).await;
    assert_eq!(r.status(), 502);
    let usage: Value = s.admin_get("/admin/usage").await.json().await.unwrap();
    assert_eq!(
        usage["tenants"]["acme"]["used_tokens"], 0,
        "a failed request must not consume budget"
    );
    assert_eq!(s.audit().await[0].record.outcome, "upstream_error");
    s.stop().await;
}

#[tokio::test]
async fn circuit_breaker_opens_skips_the_provider_and_recovers_through_a_probe() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("primary is back"))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("secondary"))
        .mount(&b)
        .await;
    let tail = "[resilience]\nmax_attempts = 1\nbase_delay_ms = 1\nmax_delay_ms = 2\nbreaker_failure_threshold = 2\nbreaker_open_secs = 1\n";
    let s = TestServer::start_with(
        |p| {
            two_provider_config(p, "", tail)
                .replace("[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 20\n", "")
        },
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;

    for _ in 0..2 {
        assert_eq!(ask(&s).await.headers()["x-relay-provider"], "secondary");
    }
    assert_eq!(requests_to(&a).await, 2);
    // breaker is open now: primary must not be contacted at all
    for _ in 0..3 {
        assert_eq!(ask(&s).await.headers()["x-relay-provider"], "secondary");
    }
    assert_eq!(
        requests_to(&a).await,
        2,
        "open breaker short-circuits the call"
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
    assert!(
        m.contains("llm_relay_circuit_breaker_state{provider=\"primary\"} 2"),
        "{m}"
    );
    assert!(
        m.contains(
            "llm_relay_provider_calls_total{provider=\"primary\",result=\"circuit_open\"} 3"
        ),
        "{m}"
    );

    tokio::time::sleep(Duration::from_millis(1_150)).await;
    let r = ask(&s).await; // half-open probe goes to primary and succeeds
    assert_eq!(r.headers()["x-relay-provider"], "primary");
    assert_eq!(ask(&s).await.headers()["x-relay-provider"], "primary");
    let m = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m.contains("llm_relay_circuit_breaker_state{provider=\"primary\"} 0"),
        "{m}"
    );
    s.stop().await;
}

#[tokio::test]
async fn every_breaker_open_returns_503() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    for srv in [&a, &b] {
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(srv)
            .await;
    }
    let tail =
        "[resilience]\nmax_attempts = 1\nbreaker_failure_threshold = 1\nbreaker_open_secs = 30\n";
    let s = TestServer::start_with(
        |p| {
            two_provider_config(p, "", tail)
                .replace("[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 20\n", "")
        },
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    assert_eq!(ask(&s).await.status(), 502);
    let r = ask(&s).await;
    assert_eq!(r.status(), 503);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "all_providers_unavailable"
    );
    s.stop().await;
}

#[tokio::test]
async fn hedging_takes_the_faster_answer_and_cancels_the_slow_one() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ok("slow primary").set_delay(Duration::from_millis(1_500)))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("fast hedge"))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "hedge_after_ms = 100", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;

    let started = Instant::now();
    let r = ask(&s).await;
    let took = started.elapsed();
    assert_eq!(r.headers()["x-relay-provider"], "secondary");
    assert!(
        took < Duration::from_millis(1_000),
        "hedge should win quickly, took {took:?}"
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
    assert!(
        m.contains("llm_relay_hedges_total{model=\"resilient\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("llm_relay_hedge_wins_total{model=\"resilient\",winner=\"hedge\"} 1"),
        "{m}"
    );
    // only the winner is billed
    let rows = s.audit().await;
    assert_eq!(rows[0].record.completion_tokens, 2);
    s.stop().await;
}

#[tokio::test]
async fn hedge_is_not_sent_when_the_primary_is_fast_and_survives_a_failing_hedge() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ok("fast primary"))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("unused"))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "hedge_after_ms = 500", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    assert_eq!(ask(&s).await.headers()["x-relay-provider"], "primary");
    assert_eq!(requests_to(&b).await, 0);
    s.stop().await;

    // slow primary, failing hedge: the primary still answers
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ok("slow but fine").set_delay(Duration::from_millis(400)))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "hedge_after_ms = 50", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let r = ask(&s).await;
    assert_eq!(r.headers()["x-relay-provider"], "primary");
    let m = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(m.contains("winner=\"primary\""), "{m}");
    s.stop().await;
}

#[tokio::test]
async fn streaming_fails_over_before_the_first_event_and_passes_chunks_through() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(sse(&["Hel", "lo ", "there"]))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let body = json!({"model":"resilient","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hi"}]});
    let r = s.post(ACME_KEY, &body).await;
    assert_eq!(r.headers()["x-relay-provider"], "secondary");
    let text = r.text().await.unwrap();
    assert_eq!(sse_text(&text), "Hello there");
    assert!(text.trim_end().ends_with("data: [DONE]"));
    let rows = s.audit().await;
    assert_eq!(rows[0].record.outcome, "ok");
    assert_eq!(rows[0].record.prompt_tokens, 4);
    assert_eq!(rows[0].record.completion_tokens, 3);
    s.stop().await;
}

#[tokio::test]
async fn a_stream_that_dies_mid_way_ends_with_an_error_event_not_a_failover() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    let truncated = ResponseTemplate::new(200)
        .insert_header("content-type", "text/event-stream")
        .set_body_string("data: {\"choices\":[{\"delta\":{\"content\":\"partial \"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"text\"}}]}\n\n");
    Mock::given(method("POST"))
        .respond_with(truncated)
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(sse(&["other"]))
        .mount(&b)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let body =
        json!({"model":"resilient","stream":true,"messages":[{"role":"user","content":"hi"}]});
    let text = s.post(ACME_KEY, &body).await.text().await.unwrap();
    assert!(sse_text(&text).starts_with("partial"), "{text}");
    let payloads = sse_payloads(&text);
    let last: Value = serde_json::from_str(payloads.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "upstream_error");
    assert!(!payloads.contains(&"[DONE]".to_owned()));
    assert_eq!(
        requests_to(&b).await,
        0,
        "tokens already reached the client, so no failover"
    );
    assert_eq!(s.audit().await[0].record.outcome, "stream_error");
    s.stop().await;
}

#[tokio::test]
async fn trace_context_and_credentials_are_forwarded_upstream() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ok("traced"))
        .mount(&a)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let r = s
        .client
        .post(s.url("/v1/chat/completions"))
        .bearer_auth(ACME_KEY)
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .json(&json!({"model":"resilient","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let seen = &a.received_requests().await.unwrap()[0];
    let tp = seen
        .headers
        .get("traceparent")
        .expect("traceparent forwarded")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
        "{tp}"
    );
    assert!(
        !tp.contains("00f067aa0ba902b7"),
        "the gateway adds its own span: {tp}"
    );
    assert_eq!(
        seen.headers.get("authorization").unwrap().to_str().unwrap(),
        "Bearer replace-me"
    );
    let body: Value = serde_json::from_slice(&seen.body).unwrap();
    assert_eq!(body["model"], "up-a", "route's upstream model name is used");
    assert_eq!(
        body["max_tokens"], 1024,
        "default cap is applied so reservations are sound"
    );
    s.stop().await;
}

#[tokio::test]
async fn provider_timeouts_are_retried_as_transient_errors() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(ok("late").set_delay(Duration::from_secs(3)))
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok("on time"))
        .mount(&b)
        .await;
    let mut m = ProviderMap::new();
    m.insert(
        "primary".into(),
        Arc::new(
            OpenAiProvider::new(
                "primary".into(),
                &a.uri(),
                None,
                Duration::from_millis(150),
                true,
            )
            .unwrap(),
        ),
    );
    m.insert("secondary".into(), provider("secondary", &b));
    let tail = "[resilience]\nmax_attempts = 1\n";
    let s = TestServer::start_with(
        |p| {
            two_provider_config(p, "", tail)
                .replace("[resilience]\nbase_delay_ms = 5\nmax_delay_ms = 20\n", "")
        },
        m,
        PriceTable::default(),
    )
    .await;
    assert_eq!(ask(&s).await.headers()["x-relay-provider"], "secondary");
    s.stop().await;
}

const SECRET: &str = "TOPSECRET-PROMPT-ECHO-91f3";

/// Everything persisted or exposed after a request: audit rows, metrics, admin API.
async fn everything_observable(s: &TestServer) -> String {
    let audit = serde_json::to_string(&s.audit().await).unwrap();
    let metrics = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    format!("{audit}\n{metrics}")
}

#[tokio::test]
async fn upstream_error_bodies_that_echo_prompts_never_reach_clients_or_the_audit_log() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    for srv in [&a, &b] {
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_body_string(format!("{{\"error\":\"could not process: {SECRET}\"}}")),
            )
            .mount(srv)
            .await;
    }
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let r = ask(&s).await;
    assert_eq!(r.status(), 502);
    assert!(!r.text().await.unwrap().contains(SECRET));
    let seen = everything_observable(&s).await;
    assert!(
        !seen.contains(SECRET),
        "upstream body leaked into audit/metrics"
    );
    assert!(seen.contains("returned status 500"), "{seen}");
    s.stop().await;
}

#[tokio::test]
async fn malformed_stream_chunks_that_quote_prompts_are_not_persisted() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    // serde's own error message would quote the offending string value
    let body = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"ok \"}}}}]}}\n\ndata: {{\"choices\":\"{SECRET}\"}}\n\n"
    );
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(body),
        )
        .mount(&a)
        .await;
    let s = TestServer::start_with(
        |p| two_provider_config(p, "", ""),
        overrides(&a, &b),
        PriceTable::default(),
    )
    .await;
    let req =
        json!({"model":"resilient","stream":true,"messages":[{"role":"user","content":"hi"}]});
    let text = s.post(ACME_KEY, &req).await.text().await.unwrap();
    assert!(!text.contains(SECRET), "{text}");
    let rows = s.audit().await;
    assert_eq!(rows[0].record.outcome, "stream_error");
    assert_eq!(rows[0].record.error.as_deref(), Some("upstream protocol"));
    assert!(!everything_observable(&s).await.contains(SECRET));
    s.stop().await;
}
