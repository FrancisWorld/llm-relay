use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use llm_relay::gateway::MIN_PEPPER_BYTES;
use llm_relay::gateway::{App, AppOptions, Bundle};
use llm_relay::hashing::{hmac_sha256_hex, sha256_hex};
use llm_relay::telemetry::{Telemetry, TelemetryOptions};
use llm_relay::{api, reload};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "llm-relay",
    version,
    about = "Provider-neutral LLM gateway with an OpenAI-style API"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the gateway.
    Serve {
        #[arg(short, long, env = "RELAY_CONFIG", default_value = "relay.toml")]
        config: PathBuf,
        /// Log as JSON lines.
        #[arg(long)]
        json_logs: bool,
        /// Override `server.listen` (useful in containers).
        #[arg(long, env = "RELAY_LISTEN")]
        listen: Option<std::net::SocketAddr>,
    },
    /// Probe a running instance's /healthz and exit non-zero if it is unhealthy.
    Healthcheck {
        #[arg(long, default_value = "http://127.0.0.1:8080/healthz")]
        url: String,
    },
    /// Validate a config file (and its price file) without starting anything.
    CheckConfig {
        #[arg(short, long, default_value = "relay.toml")]
        config: PathBuf,
    },
    /// Print the keyed digest of an API key for `api_key_hmac` (needs RELAY_KEY_PEPPER). Reads stdin when no key is given.
    HashKey { key: Option<String> },
    /// Generate a random API key and print it together with its SHA-256.
    NewKey,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::HashKey { key } => {
            let key = match key {
                Some(k) => k,
                None => {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf.trim_end_matches(['\n', '\r']).to_owned()
                }
            };
            if key.is_empty() {
                bail!("empty key");
            }
            println!("{}", hmac_sha256_hex(&pepper_from_env()?, key.as_bytes()));
            Ok(())
        }
        Command::NewKey => {
            let mut bytes = [0u8; 24];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut bytes))
                .context("reading /dev/urandom (new-key needs a Unix system)")?;
            let key = format!(
                "relay-{}",
                sha256_hex(&bytes).chars().take(40).collect::<String>()
            );
            println!(
                "key:  {key}\nhmac: {}",
                hmac_sha256_hex(&pepper_from_env()?, key.as_bytes())
            );
            Ok(())
        }
        Command::CheckConfig { config } => {
            let bundle = Bundle::load(&config)?;
            println!(
                "ok: {} providers, {} models, {} tenants, {} prices",
                bundle.config.providers.len(),
                bundle.config.models.len(),
                bundle.config.tenants.len(),
                bundle.prices.len()
            );
            Ok(())
        }
        Command::Serve {
            config,
            json_logs,
            listen,
        } => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(serve(config, json_logs, listen))
        }
        Command::Healthcheck { url } => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(3))
                    .build()?;
                client.get(&url).send().await?.error_for_status()?;
                Ok(())
            })
        }
    }
}

async fn serve(
    path: PathBuf,
    json_logs: bool,
    listen: Option<std::net::SocketAddr>,
) -> anyhow::Result<()> {
    let telemetry = Telemetry::install(TelemetryOptions {
        json_logs,
        logs: true,
    })?;
    let mut bundle = Bundle::load(&path)?;
    if let Some(addr) = listen {
        bundle.config.server.listen = addr;
    }
    let server = bundle.config.server.clone();
    let reload_cfg = bundle.config.reload.clone();
    let options = AppOptions {
        pepper: std::env::var("RELAY_KEY_PEPPER")
            .map(String::into_bytes)
            .unwrap_or_default(),
        config_path: Some(path),
        digest: Some(bundle.digest.clone()),
        ..AppOptions::default()
    };
    let app = App::new(bundle.config, bundle.prices, options).await?;
    let listener = TcpListener::bind(server.listen)
        .await
        .with_context(|| format!("binding {}", server.listen))?;
    let snapshot = app.snapshot();
    tracing::info!(
        listen = %server.listen,
        models = snapshot.models.len(),
        tenants = snapshot.tenant_keys.len(),
        prices = snapshot.prices.len(),
        "llm-relay started"
    );
    if snapshot.tenant_keys.is_empty() {
        tracing::warn!("no tenants configured: every request will be rejected with 401");
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut background = Vec::new();
    if reload_cfg.enabled {
        background.push(reload::spawn_poller(
            app.clone(),
            Duration::from_millis(reload_cfg.poll_interval_ms),
            stop_rx.clone(),
        ));
    }
    #[cfg(unix)]
    background.push(reload::spawn_sighup(app.clone(), stop_rx.clone())?);

    let result = api::serve(
        app.clone(),
        listener,
        shutdown_signal(),
        Duration::from_secs(server.shutdown_grace_secs),
    )
    .await;

    let _ = stop_tx.send(true);
    for task in background {
        let _ = task.await;
    }
    app.shutdown().await;
    telemetry.shutdown();
    tracing::info!("llm-relay stopped");
    result.map_err(Into::into)
}

/// The server-side secret mixed into API key digests.
fn pepper_from_env() -> anyhow::Result<Vec<u8>> {
    let pepper = std::env::var("RELAY_KEY_PEPPER")
        .context("RELAY_KEY_PEPPER is not set; it must match the value the server runs with")?;
    if pepper.len() < MIN_PEPPER_BYTES {
        bail!("RELAY_KEY_PEPPER must be at least {MIN_PEPPER_BYTES} bytes");
    }
    Ok(pepper.into_bytes())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received");
}
