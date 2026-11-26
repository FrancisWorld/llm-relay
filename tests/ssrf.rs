//! SSRF boundary: private upstreams are refused unless explicitly allowed, and
//! redirects are never followed.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use llm_relay::config::Config;
use llm_relay::pricing::PriceTable;
use llm_relay::provider::openai::OpenAiProvider;
use llm_relay::provider::{Provider, ProviderMap};
use serde_json::json;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

fn provider_config(base_url: &str, extra: &str) -> String {
    format!(
        "[[providers]]\nname = \"up\"\nkind = \"openai_compatible\"\nbase_url = \"{base_url}\"\n{extra}\n\
         [[models]]\nname = \"m\"\nroutes = [{{ provider = \"up\", model = \"x\" }}]\n"
    )
}

#[test]
fn config_rejects_private_upstreams_unless_explicitly_allowed() {
    for url in [
        "http://127.0.0.1:9999/v1",
        "http://localhost:11434/v1",
        "http://169.254.169.254/latest",
        "http://[::1]:8080",
        "http://192.168.1.10",
        "http://10.0.0.1",
        "http://metadata.google.internal",
    ] {
        let err = Config::from_toml(&provider_config(url, ""), Path::new("t.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("allow_private_upstreams"), "{url}: {err}");
        let allowed = provider_config(url, "allow_private_upstreams = true");
        assert!(
            Config::from_toml(&allowed, Path::new("t.toml")).is_ok(),
            "{url}"
        );
    }
    let public = provider_config("https://api.example.com/v1", "");
    assert!(Config::from_toml(&public, Path::new("t.toml")).is_ok());
}

#[tokio::test]
async fn the_adapter_enforces_the_same_rule_when_built_directly() {
    let server = MockServer::start().await; // listens on 127.0.0.1
    let timeout = Duration::from_secs(1);
    let refused = OpenAiProvider::new("p".into(), &server.uri(), None, timeout, false);
    assert!(refused.is_err());
    assert!(
        refused
            .err()
            .unwrap()
            .to_string()
            .contains("allow_private_upstreams")
    );
    assert!(OpenAiProvider::new("p".into(), &server.uri(), None, timeout, true).is_ok());
}

#[tokio::test]
async fn redirects_are_not_followed_so_an_upstream_cannot_bounce_to_an_internal_host() {
    let (a, internal) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/chat/completions", internal.uri())),
        )
        .mount(&a)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices":[{"message":{"content":"leaked"},"finish_reason":"stop"}]
        })))
        .mount(&internal)
        .await;

    let mut providers = ProviderMap::new();
    let adapter: Arc<dyn Provider> = Arc::new(
        OpenAiProvider::new(
            "up".into(),
            &a.uri(),
            Some("replace-me".into()),
            Duration::from_secs(2),
            true,
        )
        .unwrap(),
    );
    providers.insert("mock".into(), adapter);
    let s =
        TestServer::start_with(|p| config_text(p, "", ""), providers, PriceTable::default()).await;
    let r = s
        .post(
            ACME_KEY,
            &json!({"model":"relay-mock","messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    assert_eq!(
        r.status(),
        502,
        "a 3xx from upstream is a failure, not a hop"
    );
    assert_eq!(
        a.received_requests().await.unwrap().len(),
        1,
        "a redirect is final, not retried"
    );
    assert!(
        internal.received_requests().await.unwrap().is_empty(),
        "the redirect target must never be contacted"
    );
    s.stop().await;
}
