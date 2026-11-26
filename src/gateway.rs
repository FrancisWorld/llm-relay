//! Shared application state: the hot-swappable configuration snapshot, the long-lived
//! stateful components (limits, cache, breakers, metrics, audit) and per-request
//! bookkeeping.
//!
//! The split matters for hot reload. Everything derived from the config file lives in
//! an immutable [`Snapshot`] that is swapped atomically, so a request sees one
//! consistent configuration from start to finish. Everything with memory (token usage,
//! bucket levels, breaker state, cached answers) lives in [`App`] and is *reconciled*
//! with the new config instead of being rebuilt, so a reload never refunds a budget or
//! closes a tripped breaker.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::time::Instant;

use crate::audit::{AuditLog, AuditRecord};
use crate::breaker::{BreakerConfig, CircuitBreaker};
use crate::cache::Cache;
use crate::clock::{UnixClock, system_clock};
use crate::config::{Config, ConfigError, TenantConfig};
use crate::guard::Assessment;
use crate::hashing::sha256_hex;
use crate::limits::LimitRegistry;
use crate::metrics::Metrics;
use crate::pricing::PriceTable;
use crate::provider::{ProviderMap, build_providers};
use crate::redact::Redactor;
use crate::retry::RetryPolicy;
use crate::types::Usage;

#[derive(Debug, Clone)]
pub struct Route {
    pub provider: String,
    pub model: String,
}

/// A public model name and its failover chain.
#[derive(Debug, Clone)]
pub struct ModelRoute {
    pub name: String,
    pub routes: Vec<Route>,
    pub hedge_after: Option<Duration>,
}

/// Everything derived from one version of the configuration files.
pub struct Snapshot {
    pub config: Config,
    pub tenants_by_key: HashMap<String, Arc<TenantConfig>>,
    pub models: HashMap<String, Arc<ModelRoute>>,
    pub providers: ProviderMap,
    pub prices: PriceTable,
    pub redactor: Redactor,
    pub retry: RetryPolicy,
    pub breaker: BreakerConfig,
}

impl Snapshot {
    pub fn build(
        config: Config,
        prices: PriceTable,
        overrides: &ProviderMap,
    ) -> anyhow::Result<Self> {
        let providers = build_providers(&config, overrides)?;
        let tenants_by_key = config
            .tenants
            .iter()
            .map(|t| (t.api_key_sha256.to_ascii_lowercase(), Arc::new(t.clone())))
            .collect();
        let models = config
            .models
            .iter()
            .map(|m| {
                let route = ModelRoute {
                    name: m.name.clone(),
                    routes: m
                        .routes
                        .iter()
                        .map(|r| Route {
                            provider: r.provider.clone(),
                            model: r.model.clone(),
                        })
                        .collect(),
                    hedge_after: m.hedge_after_ms.map(Duration::from_millis),
                };
                (m.name.clone(), Arc::new(route))
            })
            .collect();
        let r = &config.resilience;
        let retry = RetryPolicy {
            max_attempts: r.max_attempts,
            base: Duration::from_millis(r.base_delay_ms),
            max: Duration::from_millis(r.max_delay_ms),
        };
        let breaker = BreakerConfig {
            failure_threshold: r.breaker_failure_threshold,
            open_for: Duration::from_secs(r.breaker_open_secs),
            half_open_probes: r.breaker_half_open_probes,
        };
        let redactor = Redactor::new(&config.redaction.kinds);
        Ok(Self {
            config,
            tenants_by_key,
            models,
            providers,
            prices,
            redactor,
            retry,
            breaker,
        })
    }
}

/// Config file text plus the price file it references, read together.
pub struct Bundle {
    pub config: Config,
    pub prices: PriceTable,
    /// Digest of both files' contents; equal digests mean nothing changed.
    pub digest: String,
}

impl Bundle {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        let config = Config::from_toml(&text, path)?;
        let mut digest_input = text.into_bytes();
        let prices = match &config.pricing.file {
            None => PriceTable::default(),
            Some(file) => {
                let full = path.parent().unwrap_or_else(|| Path::new(".")).join(file);
                let price_text =
                    std::fs::read_to_string(&full).map_err(|source| ConfigError::Io {
                        path: full.clone(),
                        source,
                    })?;
                digest_input.extend_from_slice(price_text.as_bytes());
                PriceTable::from_toml(&price_text, &full)?
            }
        };
        Ok(Self {
            config,
            prices,
            digest: sha256_hex(&digest_input),
        })
    }
}

#[derive(Default)]
pub struct AppOptions {
    /// Providers that replace same-named configured ones (tests, embedding).
    pub overrides: ProviderMap,
    /// Path to reload from; `None` disables [`App::reload`].
    pub config_path: Option<PathBuf>,
    /// Digest of the bundle the app was started from.
    pub digest: Option<String>,
    /// Wall clock for budget windows; defaults to the system clock.
    pub clock: Option<UnixClock>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadResult {
    Applied,
    Unchanged,
}

pub struct App {
    snapshot: ArcSwap<Snapshot>,
    pub metrics: Arc<Metrics>,
    pub audit: AuditLog,
    pub limits: LimitRegistry,
    pub cache: Cache,
    breakers: Mutex<HashMap<String, Arc<CircuitBreaker>>>,
    overrides: ProviderMap,
    config_path: Option<PathBuf>,
    digest: Mutex<Option<String>>,
}

impl App {
    pub async fn new(
        config: Config,
        prices: PriceTable,
        options: AppOptions,
    ) -> anyhow::Result<Arc<Self>> {
        let metrics = Arc::new(Metrics::new());
        let audit = AuditLog::open(&config.audit.path, config.audit.queue, Arc::clone(&metrics))?;
        let snapshot = Snapshot::build(config, prices, &options.overrides)?;
        let app = Arc::new(Self {
            limits: LimitRegistry::new(options.clock.unwrap_or_else(system_clock)),
            cache: Cache::new(snapshot.config.cache.clone()),
            snapshot: ArcSwap::from_pointee(snapshot),
            metrics,
            audit,
            breakers: Mutex::new(HashMap::new()),
            overrides: options.overrides,
            config_path: options.config_path,
            digest: Mutex::new(options.digest),
        });
        app.reconcile().await;
        Ok(app)
    }

    /// The current configuration snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    /// Aligns limits and breakers with the current snapshot and seeds new budgets from
    /// the audit log so a restart does not hand every tenant a fresh allowance.
    async fn reconcile(&self) {
        let snap = self.snapshot();
        let fresh = self.limits.sync(&snap.config.tenants);
        for id in fresh {
            let Some(budget) = self.limits.get(&id).and_then(|l| l.budget.clone()) else {
                continue;
            };
            match self
                .audit
                .tenant_tokens_since(&id, budget.window_start().saturating_mul(1_000))
                .await
            {
                Ok(used) if used > 0 => {
                    tracing::info!(tenant = %id, used, "budget seeded from audit log");
                    budget.seed(used);
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(tenant = %id, error = %e, "could not seed budget from audit log")
                }
            }
        }
        self.cache.reconfigure(snap.config.cache.clone());
        let mut breakers = self.breakers.lock().unwrap_or_else(|e| e.into_inner());
        breakers.retain(|name, _| snap.providers.contains_key(name));
        for name in snap.providers.keys() {
            match breakers.get(name) {
                Some(b) => b.reconfigure(snap.breaker),
                None => {
                    breakers.insert(name.clone(), CircuitBreaker::new(snap.breaker));
                }
            }
        }
    }

    /// Validates and installs a new configuration. On error the old one stays active.
    pub async fn apply(&self, config: Config, prices: PriceTable) -> anyhow::Result<()> {
        let old = self.snapshot();
        if config.server.listen != old.config.server.listen
            || config.server.max_body_bytes != old.config.server.max_body_bytes
            || config.audit.path != old.config.audit.path
        {
            tracing::warn!(
                "server.listen, server.max_body_bytes and audit.path need a restart; ignoring changes"
            );
        }
        let new = Snapshot::build(config, prices, &self.overrides)?;
        self.snapshot.store(Arc::new(new));
        self.reconcile().await;
        Ok(())
    }

    /// Re-reads the config files and applies them if their content changed.
    pub async fn reload(&self) -> anyhow::Result<ReloadResult> {
        let Some(path) = &self.config_path else {
            anyhow::bail!("this instance was not started from a config file");
        };
        let outcome = async {
            let bundle = Bundle::load(path)?;
            if self
                .digest
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_deref()
                == Some(&bundle.digest)
            {
                return Ok(ReloadResult::Unchanged);
            }
            self.apply(bundle.config, bundle.prices).await?;
            *self.digest.lock().unwrap_or_else(|e| e.into_inner()) = Some(bundle.digest);
            Ok(ReloadResult::Applied)
        }
        .await;
        let label = match &outcome {
            Ok(ReloadResult::Applied) => "applied",
            Ok(ReloadResult::Unchanged) => "unchanged",
            Err(_) => "failed",
        };
        self.metrics
            .config_reloads
            .with_label_values(&[label])
            .inc();
        outcome
    }

    /// Breaker for a provider (created on demand).
    pub fn breaker(&self, provider: &str) -> Arc<CircuitBreaker> {
        let cfg = self.snapshot().breaker;
        let mut map = self.breakers.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(provider.to_owned())
                .or_insert_with(|| CircuitBreaker::new(cfg)),
        )
    }

    /// Drains the audit queue. Call once, after traffic has stopped.
    pub async fn shutdown(&self) {
        self.audit.shutdown().await;
    }

    /// Records the end of a request in metrics and the audit log.
    pub fn finish(&self, ctx: &RequestContext, out: Outcome) {
        let m = &self.metrics;
        let stream = if ctx.stream { "true" } else { "false" };
        m.requests
            .with_label_values(&[&ctx.tenant, &ctx.model, out.label])
            .inc();
        let elapsed = ctx.started.elapsed();
        m.request_seconds
            .with_label_values(&[&ctx.model, stream])
            .observe(elapsed.as_secs_f64());
        m.tokens
            .with_label_values(&[&ctx.tenant, "prompt"])
            .inc_by(out.usage.prompt_tokens);
        m.tokens
            .with_label_values(&[&ctx.tenant, "completion"])
            .inc_by(out.usage.completion_tokens);
        if let Some(cost) = out.cost_micro_usd {
            m.cost_micro_usd
                .with_label_values(&[&ctx.tenant, &ctx.model])
                .inc_by(cost);
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.audit.record(AuditRecord {
            ts_ms,
            request_id: ctx.request_id.clone(),
            trace_id: ctx.trace_id.clone(),
            tenant: ctx.tenant.clone(),
            model: ctx.model.clone(),
            provider: out.provider,
            upstream_model: out.upstream_model,
            outcome: out.label.to_owned(),
            http_status: out.http_status,
            stream: ctx.stream,
            cache: out.cache.map(str::to_owned),
            prompt_tokens: out.usage.prompt_tokens,
            completion_tokens: out.usage.completion_tokens,
            cost_micro_usd: out.cost_micro_usd,
            latency_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            redactions: ctx.redactions,
            injection_score: ctx.injection.score,
            injection_rules: ctx.injection.rules.join(","),
            request_sha256: ctx.request_sha256.clone(),
            error: out.error,
        });
    }
}

/// Facts about one request, accumulated as it moves through the pipeline.
#[derive(Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub trace_id: Option<String>,
    pub started: Instant,
    pub tenant: String,
    pub model: String,
    pub stream: bool,
    pub redactions: u32,
    pub injection: Assessment,
    pub request_sha256: String,
}

impl RequestContext {
    pub fn new(request_id: String, tenant: String, trace_id: Option<String>) -> Self {
        Self {
            request_id,
            trace_id,
            started: Instant::now(),
            tenant,
            model: "-".into(),
            stream: false,
            redactions: 0,
            injection: Assessment::default(),
            request_sha256: String::new(),
        }
    }
}

/// How a request ended, as recorded in metrics and the audit log.
pub struct Outcome {
    pub label: &'static str,
    pub http_status: u16,
    pub provider: Option<String>,
    pub upstream_model: Option<String>,
    pub cache: Option<&'static str>,
    /// Tokens billed against the tenant's budget.
    pub usage: Usage,
    pub cost_micro_usd: Option<u64>,
    pub error: Option<String>,
}

impl Outcome {
    pub fn failed(label: &'static str, http_status: u16, error: String) -> Self {
        Self {
            label,
            http_status,
            provider: None,
            upstream_model: None,
            cache: None,
            usage: Usage::default(),
            cost_micro_usd: None,
            error: Some(error),
        }
    }
}
