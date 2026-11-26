//! Hot reload: atomic swap, rejection of bad files, preserved state.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use llm_relay::gateway::{App, AppOptions, Bundle, ReloadResult};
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
                ..app_options()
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
        "\n[[tenants]]\nid = \"gamma\"\napi_key_hmac = \"{}\"\n",
        key_hmac(GAMMA_KEY)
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
        .snapshot()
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
        .snapshot()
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

fn gamma_with_budget() -> String {
    format!(
        "\n[[tenants]]\nid = \"gamma\"\napi_key_hmac = \"{}\"\nbudget = {{ tokens = 1000000, window_secs = 3600 }}\nrate_limit = {{ requests_per_minute = 600000, burst = 100000 }}\n",
        key_hmac(GAMMA_KEY)
    )
}

/// Every tenant in a snapshot must have limits matching *that snapshot's* config.
fn assert_snapshot_is_self_consistent(app: &App) {
    let snap = app.snapshot();
    for t in &snap.config.tenants {
        let limits = snap
            .limits
            .get(&t.id)
            .unwrap_or_else(|| panic!("snapshot published without limits for `{}`", t.id));
        assert_eq!(
            limits.budget.is_some(),
            t.budget.is_some(),
            "budget presence for {}",
            t.id
        );
        assert_eq!(
            limits.rate.is_some(),
            t.rate_limit.is_some(),
            "rate limit presence for {}",
            t.id
        );
        if let (Some(b), Some(cfg)) = (&limits.budget, t.budget) {
            assert_eq!(
                b.snapshot().limit,
                cfg.tokens,
                "stale budget limit for {}",
                t.id
            );
        }
    }
    assert_eq!(snap.tenant_keys.len(), snap.config.tenants.len());
    for name in snap.providers.keys() {
        assert!(
            snap.breakers.contains_key(name),
            "breaker missing for provider {name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_hammering_the_gateway_during_reloads_always_see_a_consistent_snapshot() {
    let h = Harness::new("budget = { tokens = 5000000, window_secs = 3600 }", "").await;
    let s = Arc::new(h.serve().await);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let body = json!({"model":"relay-mock","max_tokens":8,"messages":[{"role":"user","content":"hammer"}]});

    let mut workers = Vec::new();
    for w in 0..6 {
        let (s, done, body) = (Arc::clone(&s), Arc::clone(&done), body.clone());
        workers.push(tokio::spawn(async move {
            let mut ok = 0u32;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                // acme exists in every config: it must never see 401 or an unlimited gap
                let r = s.post(ACME_KEY, &body).await;
                assert_eq!(r.status(), 200, "acme request failed mid-reload");
                ok += 1;
                if w % 2 == 0 {
                    // gamma flaps in and out of the config: only 200 or 401 are legal
                    let status = s.post(GAMMA_KEY, &body).await.status().as_u16();
                    assert!(status == 200 || status == 401, "unexpected {status}");
                }
            }
            ok
        }));
    }
    let checker = {
        let (app, done) = (Arc::clone(&h.app), Arc::clone(&done));
        tokio::spawn(async move {
            let mut checks = 0u64;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                assert_snapshot_is_self_consistent(&app);
                checks += 1;
                tokio::task::yield_now().await;
            }
            checks
        })
    };

    for i in 0..40u64 {
        let acme_tokens = 5_000_000 + i; // a different limit every time forces a new snapshot
        let tenants = if i % 2 == 0 {
            gamma_with_budget()
        } else {
            String::new()
        };
        std::fs::write(
            &h.config_path,
            with_pricing(&text(
                h.dir.path(),
                &format!("budget = {{ tokens = {acme_tokens}, window_secs = 3600 }}"),
                &tenants,
            )),
        )
        .unwrap();
        assert_eq!(h.app.reload().await.unwrap(), ReloadResult::Applied);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let served: u32 = futures::future::join_all(workers)
        .await
        .into_iter()
        .map(|w| w.unwrap())
        .sum();
    let checks = checker.await.unwrap();
    assert!(
        served > 50 && checks > 50,
        "the test must actually overlap with reloads ({served}, {checks})"
    );

    // No usage was lost across 40 swaps: the live counter equals what the audit log billed.
    h.app.audit.flush().await;
    let billed = h.app.audit.tenant_tokens_since("acme", 0).await.unwrap();
    let used = h
        .app
        .snapshot()
        .limits
        .get("acme")
        .unwrap()
        .budget
        .as_ref()
        .unwrap()
        .snapshot()
        .used;
    assert_eq!(used, billed);
    Arc::try_unwrap(s)
        .ok()
        .expect("workers finished")
        .stop()
        .await;
}
