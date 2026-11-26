//! Token budgets and rate limits under concurrency, and budget recovery after restart.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use llm_relay::clock::UnixClock;
use llm_relay::config::{BudgetConfig, Config};
use llm_relay::gateway::App;
use llm_relay::limits::Budget;
use llm_relay::pricing::PriceTable;
use serde_json::{Value, json};

fn fixed_clock() -> UnixClock {
    Arc::new(|| 1_000_000)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reservations_never_exceed_the_allowance() {
    let budget = Budget::new(
        BudgetConfig {
            tokens: 10_000,
            window_secs: 3_600,
        },
        fixed_clock(),
    );
    let admitted = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..5_000 {
        let (b, admitted) = (Arc::clone(&budget), Arc::clone(&admitted));
        tasks.push(tokio::spawn(async move {
            if let Ok(reservation) = b.try_reserve(7) {
                admitted.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                reservation.settle(7); // keep it
            }
        }));
    }
    let observer = {
        let b = Arc::clone(&budget);
        tokio::spawn(async move {
            for _ in 0..2_000 {
                assert!(b.snapshot().used <= 10_000, "allowance exceeded mid-flight");
                tokio::task::yield_now().await;
            }
        })
    };
    for t in tasks {
        t.await.unwrap();
    }
    observer.await.unwrap();
    assert_eq!(
        admitted.load(Ordering::SeqCst),
        10_000 / 7,
        "exactly the number that fit, no more, no fewer"
    );
    assert_eq!(budget.snapshot().used, (10_000 / 7) * 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refunds_are_reusable_and_accounting_balances_after_a_storm() {
    let budget = Budget::new(
        BudgetConfig {
            tokens: 1_000,
            window_secs: 3_600,
        },
        fixed_clock(),
    );
    let kept = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for i in 0..2_000u64 {
        let (b, kept) = (Arc::clone(&budget), Arc::clone(&kept));
        tasks.push(tokio::spawn(async move {
            // mixed outcomes: settle low, settle exact, or drop (refund)
            if let Ok(r) = b.try_reserve(10) {
                tokio::task::yield_now().await;
                match i % 3 {
                    0 => {
                        r.settle(4);
                        kept.fetch_add(4, Ordering::SeqCst);
                    }
                    1 => {
                        r.settle(10);
                        kept.fetch_add(10, Ordering::SeqCst);
                    }
                    _ => drop(r),
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let snap = budget.snapshot();
    assert_eq!(
        snap.used,
        kept.load(Ordering::SeqCst),
        "every reservation was either settled or refunded"
    );
    assert!(snap.used <= 1_000);
}

fn slow_mock_config(audit: &Path, budget_tokens: u64) -> String {
    config_text(
        audit,
        &format!("budget = {{ tokens = {budget_tokens}, window_secs = 3600 }}"),
        "",
    )
    .replace("kind = \"mock\"", "kind = \"mock\"\nlatency_ms = 400")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_http_requests_cannot_overdraw_a_tenant_budget() {
    // "hi" with max_tokens 10 reserves 17 tokens; 170 tokens admit exactly 10 requests
    // while all of them are still in flight.
    let s = TestServer::start(|p| slow_mock_config(p, 170)).await;
    let body =
        json!({"model":"relay-mock","max_tokens":10,"messages":[{"role":"user","content":"hi"}]});
    let calls = (0..50).map(|_| s.post(ACME_KEY, &body));
    let statuses: Vec<u16> = futures::future::join_all(calls)
        .await
        .iter()
        .map(|r| r.status().as_u16())
        .collect();
    let ok = statuses.iter().filter(|s| **s == 200).count();
    let limited = statuses.iter().filter(|s| **s == 429).count();
    assert_eq!((ok, limited), (10, 40), "{statuses:?}");

    let rows = s.audit().await;
    let billed: u64 = rows
        .iter()
        .map(|r| r.record.prompt_tokens + r.record.completion_tokens)
        .sum();
    let usage: Value = s.admin_get("/admin/usage").await.json().await.unwrap();
    assert_eq!(
        usage["tenants"]["acme"]["used_tokens"].as_u64().unwrap(),
        billed
    );
    assert!(billed <= 170);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_respect_the_rate_limit_burst() {
    let s = TestServer::start(|p| {
        config_text(p, "rate_limit = { requests_per_minute = 1, burst = 5 }", "")
    })
    .await;
    let calls = (0..30).map(|i| s.chat(if i % 2 == 0 { "even" } else { "odd" }));
    let ok = futures::future::join_all(calls)
        .await
        .iter()
        .filter(|r| r.status() == 200)
        .count();
    assert_eq!(ok, 5);
    s.stop().await;
}

#[tokio::test]
async fn usage_survives_a_restart_because_budgets_are_seeded_from_the_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.db");
    let text = config_text(
        &audit,
        "budget = { tokens = 100000, window_secs = 86400 }",
        "",
    );
    let start = || async {
        let config = Config::from_toml(&text, Path::new("t.toml")).unwrap();
        App::new(config, PriceTable::default(), app_options())
            .await
            .unwrap()
    };

    let first = start().await;
    let before = {
        let server = TestServer::serve(
            Arc::clone(&first),
            tempfile::tempdir().unwrap(),
            std::time::Duration::from_secs(1),
        )
        .await;
        for q in ["one", "two", "three"] {
            assert_eq!(server.chat(q).await.status(), 200);
        }
        server.app.audit.flush().await;
        let used = first
            .snapshot()
            .limits
            .get("acme")
            .unwrap()
            .budget
            .as_ref()
            .unwrap()
            .snapshot()
            .used;
        server.stop().await;
        used
    };
    assert!(before > 0);

    let second = start().await;
    let after = second
        .snapshot()
        .limits
        .get("acme")
        .unwrap()
        .budget
        .as_ref()
        .unwrap()
        .snapshot()
        .used;
    assert_eq!(
        after, before,
        "a restart must not hand out a fresh allowance"
    );
    second.shutdown().await;
}
