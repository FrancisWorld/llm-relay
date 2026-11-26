#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Once};
use std::time::Duration;

use llm_relay::api;
use llm_relay::config::Config;
use llm_relay::gateway::{App, AppOptions};
use llm_relay::hashing::hmac_sha256_hex;
use llm_relay::pricing::PriceTable;
use llm_relay::provider::ProviderMap;
use llm_relay::telemetry::{Telemetry, TelemetryOptions};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub const ACME_KEY: &str = "acme-test-key";
pub const BETA_KEY: &str = "beta-test-key";
pub const ADMIN_KEY: &str = "admin-test-key";
pub const TEST_PEPPER: &[u8] = b"test-pepper-at-least-16-bytes";

/// The config-file digest of `key` under the test pepper.
pub fn key_hmac(key: &str) -> String {
    hmac_sha256_hex(TEST_PEPPER, key.as_bytes())
}

/// App options with the test pepper installed.
pub fn app_options() -> AppOptions {
    AppOptions {
        pepper: TEST_PEPPER.to_vec(),
        ..AppOptions::default()
    }
}

static TELEMETRY: Once = Once::new();

/// Installs the tracing subscriber (without log output) once per test binary.
pub fn init_telemetry() {
    TELEMETRY.call_once(|| {
        if let Ok(t) = Telemetry::install(TelemetryOptions {
            json_logs: false,
            logs: false,
        }) {
            std::mem::forget(t);
        }
    });
}

/// A complete config with a mock provider, one model and the `acme` tenant.
/// `tenant_extra` is appended to the tenant table, `tail` to the end of the file.
pub fn config_text(audit: &Path, tenant_extra: &str, tail: &str) -> String {
    format!(
        r#"
[server]
admin_key_hmac = "{admin}"
stream_buffer = 4
request_timeout_secs = 10

[audit]
path = "{audit}"

[resilience]
base_delay_ms = 5
max_delay_ms = 20

[reload]
enabled = false

[[providers]]
name = "mock"
kind = "mock"

[[models]]
name = "relay-mock"
routes = [{{ provider = "mock", model = "mock-echo" }}]

[[tenants]]
id = "acme"
api_key_hmac = "{acme}"
{tenant_extra}

{tail}
"#,
        admin = key_hmac(ADMIN_KEY),
        acme = key_hmac(ACME_KEY),
        audit = audit.display(),
    )
}

pub struct TestServer {
    pub base: String,
    pub app: Arc<App>,
    pub dir: tempfile::TempDir,
    pub client: reqwest::Client,
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<std::io::Result<()>>>,
}

impl TestServer {
    pub async fn start(text_fn: impl FnOnce(&Path) -> String) -> Self {
        Self::start_with(text_fn, ProviderMap::new(), PriceTable::default()).await
    }

    pub async fn start_with(
        text_fn: impl FnOnce(&Path) -> String,
        overrides: ProviderMap,
        prices: PriceTable,
    ) -> Self {
        init_telemetry();
        let dir = tempfile::tempdir().unwrap();
        let text = text_fn(&dir.path().join("audit.db"));
        let config = Config::from_toml(&text, Path::new("test.toml")).unwrap();
        let grace = Duration::from_secs(config.server.shutdown_grace_secs.min(2));
        let app = App::new(
            config,
            prices,
            AppOptions {
                overrides,
                ..app_options()
            },
        )
        .await
        .unwrap();
        Self::serve(app, dir, grace).await
    }

    pub async fn serve(app: Arc<App>, dir: tempfile::TempDir, grace: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(api::serve(
            Arc::clone(&app),
            listener,
            async move {
                let _ = rx.await;
            },
            grace,
        ));
        Self {
            base,
            app,
            dir,
            client: reqwest::Client::new(),
            shutdown: Some(tx),
            handle: Some(handle),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub async fn post(&self, key: &str, body: &Value) -> reqwest::Response {
        self.client
            .post(self.url("/v1/chat/completions"))
            .bearer_auth(key)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    pub async fn chat(&self, user: &str) -> reqwest::Response {
        self.post(
            ACME_KEY,
            &json!({"model": "relay-mock", "messages": [{"role": "user", "content": user}]}),
        )
        .await
    }

    pub async fn admin_get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(self.url(path))
            .bearer_auth(ADMIN_KEY)
            .send()
            .await
            .unwrap()
    }

    /// Triggers shutdown and waits for `serve` to return.
    pub async fn stop(mut self) {
        self.trigger_shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
        self.app.shutdown().await;
    }

    pub fn trigger_shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }

    pub fn take_handle(&mut self) -> JoinHandle<std::io::Result<()>> {
        self.handle.take().expect("server handle")
    }

    pub async fn audit(&self) -> Vec<llm_relay::audit::StoredRecord> {
        self.app.audit.flush().await;
        self.app
            .audit
            .query(llm_relay::audit::AuditQuery {
                tenant: None,
                limit: 1_000,
            })
            .await
            .unwrap()
    }
}

/// Parses an SSE body into its `data:` payloads.
pub fn sse_payloads(body: &str) -> Vec<String> {
    body.split("\n\n")
        .filter_map(|event| {
            let data: Vec<&str> = event
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim_start)
                .collect();
            (!data.is_empty()).then(|| data.join("\n"))
        })
        .collect()
}

/// Concatenated `delta.content` of all chunks in an SSE body.
pub fn sse_text(body: &str) -> String {
    sse_payloads(body)
        .iter()
        .filter(|p| *p != "[DONE]")
        .filter_map(|p| serde_json::from_str::<Value>(p).ok())
        .filter_map(|v| {
            v["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}
