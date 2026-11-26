//! Hot reload: atomic swap, rejection of bad files, preserved state.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use llm_relay::gateway::{App, AppOptions, Bundle, ReloadResult};
use llm_relay::hashing::sha256_hex;
use llm_relay::reload;
use serde_json::{Value, json};
use tokio::sync::watch;

struct Harness {
    dir: tempfile::TempDir,
    config_path: PathBuf,
    app: Arc<App>,
}

fn text(dir: &Path, tenant_extra: &str, tail: &str) -> String {
    config_text(&dir.join("audit.db"), tenant_extra, tail)
}

impl Harness {
    async fn new(tenant_extra: &str, tail: &str) -> Self {
        init_telemetry();
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("relay.toml");
        std::fs::write(
            &config_path,
            with_pricing(&text(dir.path(), tenant_extra, tail)),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("prices.toml"),
            "[models.\"mock-echo\"]\ninput_per_million = 1000000\noutput_per_million = 1000000\n",
        )
        .unwrap();
        let bundle = Bundle::load(&config_path).unwrap();
        let app = App::new(
            bundle.config,
            bundle.prices,
            AppOptions {
                config_path: Some(config_path.clone()),
                digest: Some(bundle.digest),
                ..AppOptions::default()
            },
        )
        .await
        .unwrap();
        Self {
            dir,
            config_path,
            app,
        }
    }

    fn write(&self, tenant_extra: &str, tail: &str) {
        std::fs::write(
            &self.config_path,
            with_pricing(&text(self.dir.path(), tenant_extra, tail)),
        )
        .unwrap();
    }

    async fn serve(&self) -> TestServer {
        TestServer::serve(
            Arc::clone(&self.app),
            tempfile::tempdir().unwrap(),
            Duration::from_secs(1),
        )
        .await
    }
}

fn with_pricing(config: &str) -> String {
    format!("[pricing]\nfile = \"prices.toml\"\n{config}")
}

const GAMMA_KEY: &str = "gamma-test-key";

fn gamma_tenant() -> String {
    format!(
        "\n[[tenants]]\nid = \"gamma\"\napi_key_sha256 = \"{}\"\n",
        sha256_hex(GAMMA_KEY.as_bytes())
    )
}

#[tokio::test]
async fn reload_applies_new_tenants_and_models_without_a_restart() {
    let h = Harness::new("", "").await;
    let s = h.serve().await;
    let body = json!({"model":"relay-mock","messages":[{"role":"user","content":"x"}]});
    assert_eq!(s.post(GAMMA_KEY, &body).await.status(), 401);

    h.write("", &format!("{}\n[[models]]\nname = \"extra\"\nroutes = [{{ provider = \"mock\", model = \"mock-echo\" }}]\n", gamma_tenant()));
    assert_eq!(h.app.reload().await.unwrap(), ReloadResult::Applied);
    assert_eq!(s.post(GAMMA_KEY, &body).await.status(), 200);
    let extra = json!({"model":"extra","messages":[{"role":"user","content":"x"}]});
    assert_eq!(s.post(ACME_KEY, &extra).await.status(), 200);

    // removing the tenant revokes access on the next reload
    h.write("", "");
    assert_eq!(h.app.reload().await.unwrap(), ReloadResult::Applied);
    assert_eq!(s.post(GAMMA_KEY, &body).await.status(), 401);
    assert_eq!(h.app.reload().await.unwrap(), ReloadResult::Unchanged);
    s.stop().await;
}

#[tokio::test]
async fn an_invalid_config_is_rejected_and_the_previous_one_keeps_serving() {
    let h = Harness::new("", "").await;
    let s = h.serve().await;
    h.write("", "[[models]]\nname = \"broken\"\nroutes = [{ provider = \"does-not-exist\", model = \"x\" }]\n");
    let err = h.app.reload().await.unwrap_err().to_string();
    assert!(err.contains("unknown provider"), "{err}");
    assert_eq!(s.chat("still alive").await.status(), 200);

    std::fs::write(&h.config_path, "this is [not toml").unwrap();
    assert!(h.app.reload().await.is_err());
    assert_eq!(s.chat("still alive").await.status(), 200);

    let r = s
        .client
        .post(s.url("/admin/reload"))
        .bearer_auth(ADMIN_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let metrics = s
        .client
        .get(s.url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("llm_relay_config_reloads_total{result=\"failed\"} 3"),
        "{metrics}"
    );
    s.stop().await;
}

#[tokio::test]
async fn reload_keeps_token_usage_and_applies_the_new_limit() {
    let h = Harness::new("budget = { tokens = 400, window_secs = 3600 }", "").await;
    let s = h.serve().await;
    let body =
        json!({"model":"relay-mock","max_tokens":20,"messages":[{"role":"user","content":"hi"}]});
    while s.post(ACME_KEY, &body).await.status() == 200 {}
    let used_before = h
        .app
        .limits
        .get("acme")
        .unwrap()
        .budget
        .as_ref()
        .unwrap()
        .snapshot()
        .used;
    assert!(used_before > 300);

    h.write("budget = { tokens = 100000, window_secs = 3600 }", "");
    s.client
        .post(s.url("/admin/reload"))
        .bearer_auth(ADMIN_KEY)
        .send()
        .await
        .unwrap();
    let snap = h
        .app
        .limits
        .get("acme")
        .unwrap()
        .budget
        .as_ref()
        .unwrap()
        .snapshot();
    assert_eq!(
        (snap.used, snap.limit),
        (used_before, 100_000),
        "usage is retained, limit is new"
    );
    assert_eq!(s.post(ACME_KEY, &body).await.status(), 200);
    s.stop().await;
}

#[tokio::test]
async fn price_file_changes_are_picked_up() {
    let h = Harness::new("", "").await;
    let s = h.serve().await;
    let cost = |r: &reqwest::Response| r.headers()["x-relay-cost-usd"].to_str().unwrap().to_owned();
    let r = s.chat("price check").await;
    let v: Value = {
        let c1 = cost(&r);
        let v: Value = r.json().await.unwrap();
        let tokens = v["usage"]["total_tokens"].as_u64().unwrap();
        assert_eq!(c1, format!("{tokens}.000000"));
        v
    };
    std::fs::write(
        h.dir.path().join("prices.toml"),
        "[models.\"mock-echo\"]\ninput_per_million = 2000000\noutput_per_million = 2000000\n",
    )
    .unwrap();
    assert_eq!(h.app.reload().await.unwrap(), ReloadResult::Applied);
    let r = s.chat("price check").await;
    assert_eq!(
        cost(&r),
        format!(
            "{}.000000",
            v["usage"]["total_tokens"].as_u64().unwrap() * 2
        )
    );
    s.stop().await;
}

#[tokio::test]
async fn the_poller_notices_edits_on_its_own() {
    let h = Harness::new("", "").await;
    let s = h.serve().await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = reload::spawn_poller(Arc::clone(&h.app), Duration::from_millis(50), stop_rx);
    let body = json!({"model":"relay-mock","messages":[{"role":"user","content":"x"}]});
    assert_eq!(s.post(GAMMA_KEY, &body).await.status(), 401);

    h.write("", &gamma_tenant());
    let mut ok = false;
    for _ in 0..100 {
        if s.post(GAMMA_KEY, &body).await.status() == 200 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "poller never applied the new config");

    // a broken edit is reported once and ignored
    std::fs::write(&h.config_path, "garbage = [").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.post(GAMMA_KEY, &body).await.status(), 200);
    stop_tx.send(true).unwrap();
    task.await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn reload_without_a_config_path_is_an_error() {
    let s = TestServer::start(|a| config_text(a, "", "")).await;
    assert!(s.app.reload().await.is_err());
    s.stop().await;
}
