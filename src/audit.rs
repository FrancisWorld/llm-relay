//! Request audit log in SQLite.
//!
//! One row per request, whatever its outcome: who (tenant), what (model, provider),
//! how it went (outcome, status, latency, tokens, cost), and the safety signals
//! (redaction count, injection score). **Prompt and completion text are never stored**;
//! a SHA-256 of the redacted request is kept so identical requests can be correlated.
//!
//! Writes happen on a dedicated thread fed by a bounded queue: the request path never
//! waits on disk. If the queue is full the record is dropped and counted
//! (`audit_records_dropped_total`); losing an audit row is preferred to stalling
//! traffic, and the counter makes the loss visible. Rows are committed in batches.
//! The same database seeds token budgets after a restart.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::metrics::Metrics;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    trace_id TEXT,
    tenant TEXT NOT NULL,
    model TEXT NOT NULL,
    provider TEXT,
    upstream_model TEXT,
    outcome TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    stream INTEGER NOT NULL,
    cache TEXT,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cost_micro_usd INTEGER,
    latency_ms INTEGER NOT NULL,
    redactions INTEGER NOT NULL,
    injection_score INTEGER NOT NULL,
    injection_rules TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    error TEXT
);
CREATE INDEX IF NOT EXISTS audit_tenant_ts ON audit (tenant, ts_ms);
";

const BATCH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts_ms: u64,
    pub request_id: String,
    pub trace_id: Option<String>,
    pub tenant: String,
    pub model: String,
    pub provider: Option<String>,
    pub upstream_model: Option<String>,
    /// `ok`, `cache_hit`, `rate_limited`, `budget_exceeded`, `injection_blocked`,
    /// `invalid_request`, `upstream_error`, `client_cancelled`, `stream_error`.
    pub outcome: String,
    pub http_status: u16,
    pub stream: bool,
    /// `exact` or `semantic` when answered from cache.
    pub cache: Option<String>,
    /// Tokens billed against the budget (zero for cache hits).
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_micro_usd: Option<u64>,
    pub latency_ms: u64,
    pub redactions: u32,
    pub injection_score: u32,
    pub injection_rules: String,
    pub request_sha256: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub id: i64,
    #[serde(flatten)]
    pub record: AuditRecord,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub tenant: Option<String>,
    pub limit: usize,
}

enum Message {
    Record(Box<AuditRecord>),
    Flush(oneshot::Sender<()>),
    Shutdown,
}

fn db_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn db_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub struct AuditLog {
    path: PathBuf,
    tx: SyncSender<Message>,
    worker: Mutex<Option<JoinHandle<()>>>,
    metrics: Arc<Metrics>,
}

impl AuditLog {
    /// Opens (creating if needed) the database and starts the writer thread.
    pub fn open(path: &Path, queue: usize, metrics: Arc<Metrics>) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        let (tx, rx) = mpsc::sync_channel(queue.max(1));
        let written = metrics.audit_written.clone();
        let worker = std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || writer_loop(conn, rx, &written))?;
        Ok(Self {
            path: path.to_owned(),
            tx,
            worker: Mutex::new(Some(worker)),
            metrics,
        })
    }

    /// Queues a record without blocking. Returns `false` if it had to be dropped.
    pub fn record(&self, record: AuditRecord) -> bool {
        match self.tx.try_send(Message::Record(Box::new(record))) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.metrics.audit_dropped.inc();
                tracing::warn!("audit queue full or closed; record dropped");
                false
            }
        }
    }

    /// Resolves once everything queued before this call is durably committed.
    pub async fn flush(&self) {
        let (done, wait) = oneshot::channel();
        let tx = self.tx.clone();
        // A blocking send is fine on the blocking pool; it only waits for queue space.
        let sent = tokio::task::spawn_blocking(move || tx.send(Message::Flush(done)).is_ok()).await;
        if matches!(sent, Ok(true)) {
            let _ = wait.await;
        }
    }

    /// Drains the queue and stops the writer thread.
    pub async fn shutdown(&self) {
        let tx = self.tx.clone();
        let handle = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = tx.send(Message::Shutdown);
            if let Some(h) = handle {
                let _ = h.join();
            }
        })
        .await;
    }

    fn reader(&self) -> rusqlite::Result<Connection> {
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(conn)
    }

    /// Most recent records first.
    pub async fn query(&self, q: AuditQuery) -> anyhow::Result<Vec<StoredRecord>> {
        let conn = self.reader()?;
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<StoredRecord>> {
            let mut stmt = conn.prepare(
                "SELECT id, ts_ms, request_id, trace_id, tenant, model, provider, upstream_model, outcome,
                        http_status, stream, cache, prompt_tokens, completion_tokens, cost_micro_usd,
                        latency_ms, redactions, injection_score, injection_rules, request_sha256, error
                 FROM audit WHERE (?1 IS NULL OR tenant = ?1) ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![q.tenant, db_i64(q.limit as u64)], |r| {
                Ok(StoredRecord {
                    id: r.get(0)?,
                    record: AuditRecord {
                        ts_ms: db_u64(r.get(1)?),
                        request_id: r.get(2)?,
                        trace_id: r.get(3)?,
                        tenant: r.get(4)?,
                        model: r.get(5)?,
                        provider: r.get(6)?,
                        upstream_model: r.get(7)?,
                        outcome: r.get(8)?,
                        http_status: u16::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
                        stream: r.get::<_, i64>(10)? != 0,
                        cache: r.get(11)?,
                        prompt_tokens: db_u64(r.get(12)?),
                        completion_tokens: db_u64(r.get(13)?),
                        cost_micro_usd: r.get::<_, Option<i64>>(14)?.map(db_u64),
                        latency_ms: db_u64(r.get(15)?),
                        redactions: u32::try_from(r.get::<_, i64>(16)?).unwrap_or(0),
                        injection_score: u32::try_from(r.get::<_, i64>(17)?).unwrap_or(0),
                        injection_rules: r.get(18)?,
                        request_sha256: r.get(19)?,
                        error: r.get(20)?,
                    },
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?
    }

    /// Tokens billed to `tenant` since `since_ms`, for seeding budgets after a restart.
    ///
    /// Summed in `u128` on this side rather than with SQL `SUM`: SQLite raises an error
    /// when an integer sum overflows `i64`, and a few clamped rows (see `db_i64`) are
    /// enough to get there. The result saturates at `u64::MAX`.
    pub async fn tenant_tokens_since(&self, tenant: &str, since_ms: u64) -> anyhow::Result<u64> {
        let conn = self.reader()?;
        let tenant = tenant.to_owned();
        tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
            let mut stmt = conn.prepare(
                "SELECT prompt_tokens, completion_tokens FROM audit WHERE tenant = ?1 AND ts_ms >= ?2",
            )?;
            let rows = stmt.query_map(params![tenant, db_i64(since_ms)], |r| {
                Ok((db_u64(r.get(0)?), db_u64(r.get(1)?)))
            })?;
            let mut total: u128 = 0;
            for row in rows {
                let (prompt, completion) = row?;
                total += u128::from(prompt) + u128::from(completion);
            }
            Ok(u64::try_from(total).unwrap_or(u64::MAX))
        })
        .await?
    }
}

fn writer_loop(mut conn: Connection, rx: Receiver<Message>, written: &prometheus::IntCounter) {
    let mut flushes: Vec<oneshot::Sender<()>> = Vec::new();
    loop {
        let Ok(first) = rx.recv() else { return };
        let mut batch: Vec<Box<AuditRecord>> = Vec::new();
        let mut stop = false;
        let mut next = Some(first);
        while let Some(msg) = next.take() {
            match msg {
                Message::Record(r) => batch.push(r),
                Message::Flush(done) => flushes.push(done),
                Message::Shutdown => stop = true,
            }
            if batch.len() < BATCH && !stop {
                next = rx.try_recv().ok();
            }
        }
        match insert_batch(&mut conn, &batch) {
            Ok(()) => written.inc_by(batch.len() as u64),
            Err(e) => tracing::error!(error = %e, rows = batch.len(), "audit batch failed"),
        }
        for done in flushes.drain(..) {
            let _ = done.send(());
        }
        if stop {
            return;
        }
    }
}

fn insert_batch(conn: &mut Connection, batch: &[Box<AuditRecord>]) -> rusqlite::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO audit (ts_ms, request_id, trace_id, tenant, model, provider, upstream_model,
                outcome, http_status, stream, cache, prompt_tokens, completion_tokens, cost_micro_usd,
                latency_ms, redactions, injection_score, injection_rules, request_sha256, error)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
        )?;
        for r in batch {
            stmt.execute(params![
                db_i64(r.ts_ms),
                r.request_id,
                r.trace_id,
                r.tenant,
                r.model,
                r.provider,
                r.upstream_model,
                r.outcome,
                r.http_status,
                r.stream,
                r.cache,
                db_i64(r.prompt_tokens),
                db_i64(r.completion_tokens),
                r.cost_micro_usd.map(db_i64),
                db_i64(r.latency_ms),
                r.redactions,
                r.injection_score,
                r.injection_rules,
                r.request_sha256,
                r.error,
            ])?;
        }
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample(tenant: &str, tokens: (u64, u64), ts_ms: u64) -> AuditRecord {
        AuditRecord {
            ts_ms,
            request_id: "req-1".into(),
            trace_id: Some("abc".into()),
            tenant: tenant.into(),
            model: "m".into(),
            provider: Some("p".into()),
            upstream_model: Some("um".into()),
            outcome: "ok".into(),
            http_status: 200,
            stream: true,
            cache: None,
            prompt_tokens: tokens.0,
            completion_tokens: tokens.1,
            cost_micro_usd: Some(42),
            latency_ms: 7,
            redactions: 2,
            injection_score: 3,
            injection_rules: "a,b".into(),
            request_sha256: "ff".into(),
            error: None,
        }
    }

    #[tokio::test]
    async fn persists_and_queries_records() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("a.db"), 16, Arc::new(Metrics::new())).unwrap();
        assert!(log.record(sample("acme", (10, 5), 1_000)));
        let mut other = sample("beta", (1, 1), 2_000);
        other.cost_micro_usd = None;
        other.error = Some("boom".into());
        assert!(log.record(other.clone()));
        log.flush().await;

        let all = log
            .query(AuditQuery {
                tenant: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].record, other, "newest first");
        let acme = log
            .query(AuditQuery {
                tenant: Some("acme".into()),
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(acme.len(), 1);
        assert_eq!(acme[0].record.cost_micro_usd, Some(42));
        assert_eq!(
            log.query(AuditQuery {
                tenant: None,
                limit: 1
            })
            .await
            .unwrap()
            .len(),
            1
        );
        log.shutdown().await;
    }

    #[tokio::test]
    async fn sums_a_tenants_tokens_since_a_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("a.db"), 16, Arc::new(Metrics::new())).unwrap();
        log.record(sample("acme", (10, 5), 1_000));
        log.record(sample("acme", (20, 10), 5_000));
        log.record(sample("beta", (1, 1), 5_000));
        log.flush().await;
        assert_eq!(log.tenant_tokens_since("acme", 2_000).await.unwrap(), 30);
        assert_eq!(log.tenant_tokens_since("beta", 2_000).await.unwrap(), 2);
        assert_eq!(log.tenant_tokens_since("acme", 0).await.unwrap(), 45);
        assert_eq!(log.tenant_tokens_since("nobody", 0).await.unwrap(), 0);
        log.shutdown().await;
    }

    #[tokio::test]
    async fn token_sums_near_integer_bounds_saturate_instead_of_erroring() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("a.db"), 16, Arc::new(Metrics::new())).unwrap();
        // u64::MAX does not fit SQLite's i64; it is clamped to i64::MAX on insert.
        log.record(sample("big", (u64::MAX, u64::MAX), 1_000));
        log.record(sample("big", (u64::MAX, 1), 1_001));
        log.record(sample("edge", (i64::MAX as u64, 0), 1_000));
        log.record(sample("edge", (0, 1), 1_001));
        log.record(sample("small", (1, 2), 1_000));
        log.flush().await;
        // A SQL SUM over these rows would fail with an integer overflow.
        assert_eq!(log.tenant_tokens_since("big", 0).await.unwrap(), u64::MAX);
        assert_eq!(
            log.tenant_tokens_since("edge", 0).await.unwrap(),
            i64::MAX as u64 + 1
        );
        assert_eq!(log.tenant_tokens_since("small", 0).await.unwrap(), 3);
        let rows = log
            .query(AuditQuery {
                tenant: Some("big".into()),
                limit: 5,
            })
            .await
            .unwrap();
        assert_eq!(
            rows[1].record.prompt_tokens,
            i64::MAX as u64,
            "clamped at insert"
        );
        log.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_commits_everything_queued_and_later_records_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let metrics = Arc::new(Metrics::new());
        let log = AuditLog::open(&path, 1_000, Arc::clone(&metrics)).unwrap();
        for i in 0..500 {
            assert!(log.record(sample("acme", (1, 1), i)));
        }
        log.shutdown().await;
        let rows = log
            .query(AuditQuery {
                tenant: None,
                limit: 1_000,
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 500);
        assert!(!log.record(sample("acme", (1, 1), 9)), "writer is gone");
        assert_eq!(metrics.audit_dropped.get(), 1);
        assert_eq!(metrics.audit_written.get(), 500);
    }

    #[tokio::test]
    async fn full_queue_drops_and_counts_instead_of_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let metrics = Arc::new(Metrics::new());
        let log = AuditLog::open(&dir.path().join("a.db"), 1, Arc::clone(&metrics)).unwrap();
        let accepted = (0..2_000)
            .filter(|i| log.record(sample("acme", (1, 1), *i)))
            .count();
        log.flush().await;
        let stored = log
            .query(AuditQuery {
                tenant: None,
                limit: 5_000,
            })
            .await
            .unwrap()
            .len();
        assert_eq!(stored, accepted);
        assert_eq!(metrics.audit_dropped.get() as usize, 2_000 - accepted);
        log.shutdown().await;
    }
}
