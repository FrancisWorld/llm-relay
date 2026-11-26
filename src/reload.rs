//! Hot reload: polls the config (and price) files and applies changes atomically.
//!
//! Polling content digests instead of using filesystem notifications trades a little
//! latency for portability: it behaves identically on Linux, macOS, Docker bind mounts
//! and Kubernetes ConfigMap symlink swaps, all of which have bitten inotify-based
//! watchers. A file that fails validation is reported and ignored; the previous
//! configuration keeps serving. `SIGHUP` and `POST /admin/reload` trigger the same path.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::gateway::{App, ReloadResult};

/// Spawns the polling task; it stops when `stop` flips to `true`.
pub fn spawn_poller(
    app: Arc<App>,
    interval: Duration,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_error = String::new();
        loop {
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                _ = stop.changed() => return,
            }
            match app.reload().await {
                Ok(ReloadResult::Applied) => {
                    last_error.clear();
                    tracing::info!("configuration reloaded");
                }
                Ok(ReloadResult::Unchanged) => {}
                Err(e) => {
                    // Log each distinct failure once, not every poll.
                    let message = e.to_string();
                    if message != last_error {
                        tracing::error!(error = %message, "configuration reload rejected; keeping previous configuration");
                        last_error = message;
                    }
                }
            }
        }
    })
}

/// Reloads whenever the process receives `SIGHUP`.
#[cfg(unix)]
pub fn spawn_sighup(
    app: Arc<App>,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup())?;
    Ok(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = hup.recv() => match app.reload().await {
                    Ok(result) => tracing::info!(?result, "SIGHUP reload"),
                    Err(e) => tracing::error!(error = %e, "SIGHUP reload rejected"),
                },
                _ = stop.changed() => return,
            }
        }
    }))
}
