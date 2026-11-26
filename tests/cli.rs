//! Drives the compiled binary: key helpers, config validation, and a real
//! start / serve / SIGTERM / clean-exit cycle.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_llm-relay");

const PEPPER: &str = "relay-demo-pepper-not-secret";

fn run(args: &[&str]) -> (bool, String, String) {
    run_with(args, Some(PEPPER))
}

fn run_with(args: &[&str], pepper: Option<&str>) -> (bool, String, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_remove("RELAY_KEY_PEPPER");
    if let Some(p) = pepper {
        cmd.env("RELAY_KEY_PEPPER", p);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn hash_key_is_a_peppered_hmac_from_arg_and_stdin() {
    let a = run(&["hash-key", "test"]).1.trim().to_owned();
    assert_eq!(a.len(), 64);
    assert_ne!(
        a, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "must not be the plain SHA-256"
    );
    let mut child = Command::new(BIN)
        .arg("hash-key")
        .env("RELAY_KEY_PEPPER", PEPPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"test\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), a);
    let other = run_with(&["hash-key", "test"], Some("a-completely-different-pepper"));
    assert_ne!(other.1.trim(), a, "the pepper changes the digest");
    assert!(!run(&["hash-key", ""]).0);
}

#[test]
fn key_helpers_refuse_to_run_without_a_usable_pepper() {
    for pepper in [None, Some("short")] {
        let (ok, _, err) = run_with(&["hash-key", "k"], pepper);
        assert!(!ok && err.contains("RELAY_KEY_PEPPER"), "{err}");
        assert!(!run_with(&["new-key"], pepper).0);
    }
}

#[test]
fn new_key_prints_a_key_and_its_digest() {
    let (ok, out, _) = run(&["new-key"]);
    assert!(ok);
    let key = out
        .lines()
        .next()
        .unwrap()
        .strip_prefix("key:")
        .unwrap()
        .trim()
        .to_owned();
    let digest = out
        .lines()
        .nth(1)
        .unwrap()
        .strip_prefix("hmac:")
        .unwrap()
        .trim()
        .to_owned();
    assert!(key.starts_with("relay-") && key.len() > 30);
    assert_eq!(run(&["hash-key", &key]).1.trim(), digest);
}

#[test]
fn shipped_demo_digests_match_the_documented_demo_pepper() {
    let example = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/config/relay.example.toml"
    ))
    .unwrap();
    for key in ["relay-demo-key", "relay-demo-admin"] {
        let digest = run(&["hash-key", key]).1.trim().to_owned();
        assert!(
            example.contains(&digest),
            "{key} digest missing from the example config"
        );
    }
}

#[test]
fn check_config_accepts_the_shipped_example_and_rejects_garbage() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/config/relay.example.toml");
    let (ok, out, _) = run(&["check-config", "--config", example]);
    assert!(ok, "{out}");
    assert!(
        out.contains("1 providers, 3 models, 1 tenants, 1 prices"),
        "{out}"
    );
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "[[models]]\nname = \"x\"\nroutes = []\n").unwrap();
    let (ok, _, err) = run(&["check-config", "--config", bad.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("no routes"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn serve_answers_requests_and_exits_cleanly_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let example = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/config/relay.example.toml"
    ))
    .unwrap();
    let text = example
        .replace("127.0.0.1:8080", &format!("127.0.0.1:{port}"))
        .replace(
            "relay-audit.db",
            dir.path().join("audit.db").to_str().unwrap(),
        )
        .replace("prices.example.toml", "prices.toml");
    std::fs::write(dir.path().join("relay.toml"), text).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/config/prices.example.toml"),
        dir.path().join("prices.toml"),
    )
    .unwrap();

    let mut child = Command::new(BIN)
        .env("RELAY_KEY_PEPPER", PEPPER)
        .args([
            "serve",
            "--config",
            dir.path().join("relay.toml").to_str().unwrap(),
            "--json-logs",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();
    let mut up = false;
    for _ in 0..100 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !up {
        let _ = child.kill();
        panic!("server did not start");
    }

    let reply: serde_json::Value = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth("relay-demo-key")
        .json(&serde_json::json!({"model":"resilient","messages":[{"role":"user","content":"hello from the CLI test"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        reply["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("hello from the CLI test")
    );

    // Exact PID only: the process we spawned.
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let out = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let logs = String::from_utf8_lossy(&out.stdout);
    assert!(
        logs.contains("llm-relay started") && logs.contains("llm-relay stopped"),
        "{logs}"
    );
}

#[test]
fn healthcheck_fails_when_nothing_is_listening() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (ok, _, err) = run(&[
        "healthcheck",
        "--url",
        &format!("http://127.0.0.1:{port}/healthz"),
    ]);
    assert!(!ok);
    assert!(!err.is_empty());
}

#[test]
fn serve_refuses_to_start_without_a_pepper() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/config/relay.example.toml");
    let (ok, _, err) = run_with(&["serve", "--config", example], None);
    assert!(!ok);
    assert!(err.contains("RELAY_KEY_PEPPER"), "{err}");
}
