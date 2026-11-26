//! TOML configuration: parsing, defaults and cross-reference validation.
//!
//! Secrets never live in the file: tenant API keys are stored as SHA-256 digests and
//! upstream provider keys are read from an environment variable named by the config.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid TOML in {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub pricing: PricingConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub redaction: RedactionConfig,
    #[serde(default)]
    pub injection: InjectionConfig,
    #[serde(default)]
    pub resilience: ResilienceConfig,
    #[serde(default)]
    pub reload: ReloadConfig,
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
    #[serde(default)]
    pub models: Vec<ModelConfig>,
    #[serde(default)]
    pub tenants: Vec<TenantConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub request_timeout_secs: u64,
    pub max_body_bytes: usize,
    pub max_messages: usize,
    pub max_prompt_chars: usize,
    /// Completion tokens reserved when a request sets no `max_tokens`.
    pub default_max_tokens: u32,
    /// Chunks buffered between the upstream reader and the client socket.
    pub stream_buffer: usize,
    pub shutdown_grace_secs: u64,
    /// SHA-256 (hex) of the admin key. Admin endpoints are disabled when absent.
    pub admin_key_sha256: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            request_timeout_secs: 60,
            max_body_bytes: 262_144,
            max_messages: 256,
            max_prompt_chars: 200_000,
            default_max_tokens: 1024,
            stream_buffer: 16,
            shutdown_grace_secs: 10,
            admin_key_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConfig {
    pub path: PathBuf,
    /// Records buffered for the writer thread before new ones are dropped (and counted).
    pub queue: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("relay-audit.db"),
            queue: 4096,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingConfig {
    /// Path of the user-supplied price file; relative paths resolve against the config.
    pub file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
    /// Only requests with `temperature` explicitly set to 0 are cached.
    DeterministicOnly,
    /// Every request is cached, whatever its sampling settings.
    Always,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub ttl_secs: u64,
    pub max_entries: usize,
    pub mode: CacheMode,
    pub semantic: SemanticConfig,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_secs: 300,
            max_entries: 1024,
            mode: CacheMode::DeterministicOnly,
            semantic: SemanticConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SemanticConfig {
    pub enabled: bool,
    /// Minimum Jaccard similarity of word shingles for a semantic hit.
    pub threshold: f64,
}

impl Default for SemanticConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: 0.9,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    Email,
    Phone,
    CreditCard,
    Cpf,
    Ssn,
    Ipv4,
}

impl PiiKind {
    pub const ALL: [PiiKind; 6] = [
        PiiKind::Email,
        PiiKind::Phone,
        PiiKind::CreditCard,
        PiiKind::Cpf,
        PiiKind::Ssn,
        PiiKind::Ipv4,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PiiKind::Email => "EMAIL",
            PiiKind::Phone => "PHONE",
            PiiKind::CreditCard => "CARD",
            PiiKind::Cpf => "CPF",
            PiiKind::Ssn => "SSN",
            PiiKind::Ipv4 => "IP",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RedactionConfig {
    pub enabled: bool,
    pub requests: bool,
    pub responses: bool,
    pub kinds: Vec<PiiKind>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests: true,
            responses: true,
            kinds: PiiKind::ALL.to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionMode {
    Off,
    /// Score and report (header, audit log, metric) but forward the request.
    Flag,
    /// Reject requests scoring at or above the threshold.
    Block,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InjectionConfig {
    pub mode: InjectionMode,
    pub threshold: u32,
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            mode: InjectionMode::Flag,
            threshold: 6,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResilienceConfig {
    /// Attempts per route (first try included).
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    /// Longest silence tolerated from a streaming upstream (first event included).
    pub stream_idle_timeout_ms: u64,
    pub breaker_failure_threshold: u32,
    pub breaker_open_secs: u64,
    pub breaker_half_open_probes: u32,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 100,
            max_delay_ms: 2_000,
            stream_idle_timeout_ms: 15_000,
            breaker_failure_threshold: 5,
            breaker_open_secs: 30,
            breaker_half_open_probes: 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReloadConfig {
    pub enabled: bool,
    pub poll_interval_ms: u64,
}

impl Default for ReloadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_ms: 1_000,
        }
    }
}

// `deny_unknown_fields` cannot be combined with `flatten`, so provider typos are not rejected.
#[derive(Debug, Clone, Deserialize)]
pub struct ProviderConfig {
    pub name: String,
    #[serde(flatten)]
    pub kind: ProviderKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProviderKind {
    /// Deterministic built-in provider: needs no network and no key.
    Mock {
        #[serde(default)]
        latency_ms: u64,
        #[serde(default = "default_token_delay")]
        token_delay_ms: u64,
        /// Extra delay applied to the `mock-slow` model.
        #[serde(default = "default_slow")]
        slow_ms: u64,
    },
    /// Any server speaking the OpenAI chat completions protocol.
    OpenaiCompatible {
        base_url: String,
        /// Environment variable holding the bearer token; omit for unauthenticated servers.
        api_key_env: Option<String>,
        #[serde(default = "default_provider_timeout")]
        timeout_secs: u64,
        /// Permit loopback, private and link-local upstream addresses (local servers,
        /// the demo, test doubles). Off by default as an SSRF boundary; see `ssrf`.
        #[serde(default)]
        allow_private_upstreams: bool,
    },
}

fn default_token_delay() -> u64 {
    0
}
fn default_slow() -> u64 {
    2_000
}
fn default_provider_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    /// Name clients put in the `model` field.
    pub name: String,
    /// Ordered failover chain.
    pub routes: Vec<RouteConfig>,
    /// If the current route has not answered after this many milliseconds, race the next.
    pub hedge_after_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub provider: String,
    pub model: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantConfig {
    pub id: String,
    /// SHA-256 (lowercase hex) of the tenant's API key; see `llm-relay hash-key`.
    pub api_key_sha256: String,
    /// Empty means every configured model is allowed.
    #[serde(default)]
    pub allowed_models: Vec<String>,
    pub budget: Option<BudgetConfig>,
    pub rate_limit: Option<RateLimitConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    /// Total tokens (prompt + completion) per window.
    pub tokens: u64,
    /// Fixed window length, aligned to the Unix epoch.
    pub window_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub requests_per_minute: u32,
    pub burst: u32,
}

impl Config {
    /// Reads, parses and validates a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text, path)
    }

    pub fn from_toml(text: &str, origin: &Path) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: origin.to_owned(),
            message: e.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |msg: String| Err(ConfigError::Invalid(msg));

        let providers: HashSet<&str> = self.providers.iter().map(|p| p.name.as_str()).collect();
        if providers.len() != self.providers.len() {
            return bad("provider names must be unique".into());
        }
        let mut models = HashSet::new();
        for m in &self.models {
            if !models.insert(m.name.as_str()) {
                return bad(format!("model `{}` is defined twice", m.name));
            }
            if m.routes.is_empty() {
                return bad(format!("model `{}` has no routes", m.name));
            }
            if let Some(r) = m
                .routes
                .iter()
                .find(|r| !providers.contains(r.provider.as_str()))
            {
                return bad(format!(
                    "model `{}` routes to unknown provider `{}`",
                    m.name, r.provider
                ));
            }
            if m.hedge_after_ms == Some(0) {
                return bad(format!(
                    "model `{}`: hedge_after_ms must be positive",
                    m.name
                ));
            }
        }
        for p in &self.providers {
            if let ProviderKind::OpenaiCompatible {
                base_url,
                allow_private_upstreams,
                ..
            } = &p.kind
                && let Err(reason) = crate::ssrf::check_url(base_url, *allow_private_upstreams)
            {
                return bad(format!("provider `{}`: {reason}", p.name));
            }
        }

        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        for t in &self.tenants {
            if t.id.trim().is_empty() || !ids.insert(t.id.as_str()) {
                return bad(format!("tenant id `{}` is empty or duplicated", t.id));
            }
            if !is_sha256_hex(&t.api_key_sha256) {
                return bad(format!(
                    "tenant `{}`: api_key_sha256 must be 64 hex characters",
                    t.id
                ));
            }
            if !keys.insert(t.api_key_sha256.to_ascii_lowercase()) {
                return bad(format!("tenant `{}` reuses another tenant's API key", t.id));
            }
            if let Some(m) = t
                .allowed_models
                .iter()
                .find(|m| !models.contains(m.as_str()))
            {
                return bad(format!("tenant `{}` allows unknown model `{m}`", t.id));
            }
            if t.budget
                .is_some_and(|b| b.tokens == 0 || b.window_secs == 0)
            {
                return bad(format!(
                    "tenant `{}`: budget needs positive tokens and window_secs",
                    t.id
                ));
            }
            if t.rate_limit
                .is_some_and(|r| r.requests_per_minute == 0 || r.burst == 0)
            {
                return bad(format!(
                    "tenant `{}`: rate_limit values must be positive",
                    t.id
                ));
            }
        }
        if let Some(admin) = &self.server.admin_key_sha256
            && !is_sha256_hex(admin)
        {
            return bad("server.admin_key_sha256 must be 64 hex characters".into());
        }
        if self.server.stream_buffer == 0 || self.server.default_max_tokens == 0 {
            return bad("server.stream_buffer and default_max_tokens must be positive".into());
        }
        let r = &self.resilience;
        if r.max_attempts == 0
            || r.breaker_failure_threshold == 0
            || r.breaker_half_open_probes == 0
        {
            return bad("resilience attempts, thresholds and probes must be positive".into());
        }
        if r.max_delay_ms < r.base_delay_ms {
            return bad("resilience.max_delay_ms must be >= base_delay_ms".into());
        }
        if !(0.0..=1.0).contains(&self.cache.semantic.threshold) {
            return bad("cache.semantic.threshold must be between 0 and 1".into());
        }
        Ok(())
    }

    /// Model lookup table by public name.
    pub fn model_index(&self) -> HashMap<&str, &ModelConfig> {
        self.models.iter().map(|m| (m.name.as_str(), m)).collect()
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn parse(extra: &str) -> Result<Config, ConfigError> {
        let text = format!(
            r#"
[[providers]]
name = "m"
kind = "mock"

[[models]]
name = "fast"
routes = [{{ provider = "m", model = "mock-echo" }}]
{extra}
"#
        );
        Config::from_toml(&text, Path::new("test.toml"))
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let c = parse("").unwrap();
        assert_eq!(c.server.listen.port(), 8080);
        assert!(c.cache.enabled);
        assert_eq!(c.resilience.max_attempts, 3);
        assert_eq!(c.model_index().len(), 1);
        assert!(matches!(
            c.providers[0].kind,
            ProviderKind::Mock { slow_ms: 2000, .. }
        ));
    }

    #[test]
    fn parses_tenants_and_openai_provider() {
        let text = format!(
            r#"
[[providers]]
name = "up"
kind = "openai_compatible"
base_url = "http://localhost:9999/v1"
allow_private_upstreams = true
api_key_env = "UPSTREAM_API_KEY"

[[models]]
name = "fast"
hedge_after_ms = 250
routes = [{{ provider = "up", model = "x" }}]

[[tenants]]
id = "acme"
api_key_sha256 = "{KEY}"
allowed_models = ["fast"]
budget = {{ tokens = 1000, window_secs = 60 }}
rate_limit = {{ requests_per_minute = 30, burst = 5 }}
"#
        );
        let c = Config::from_toml(&text, Path::new("t.toml")).unwrap();
        assert_eq!(c.tenants[0].budget.unwrap().tokens, 1000);
        assert_eq!(c.models[0].hedge_after_ms, Some(250));
    }

    #[test]
    fn rejects_bad_references_and_values() {
        let cases = [
            (
                "[[models]]\nname=\"fast\"\nroutes=[{provider=\"m\",model=\"x\"}]",
                "defined twice",
            ),
            ("[[models]]\nname=\"o\"\nroutes=[]", "no routes"),
            (
                "[[models]]\nname=\"o\"\nroutes=[{provider=\"zzz\",model=\"x\"}]",
                "unknown provider",
            ),
            (
                "[[models]]\nname=\"o\"\nhedge_after_ms=0\nroutes=[{provider=\"m\",model=\"x\"}]",
                "hedge",
            ),
            ("[[tenants]]\nid=\"a\"\napi_key_sha256=\"short\"", "64 hex"),
            (
                &format!(
                    "[[tenants]]\nid=\"a\"\napi_key_sha256=\"{KEY}\"\nallowed_models=[\"nope\"]"
                ),
                "unknown model",
            ),
            (
                &format!(
                    "[[tenants]]\nid=\"a\"\napi_key_sha256=\"{KEY}\"\n[[tenants]]\nid=\"b\"\napi_key_sha256=\"{KEY}\""
                ),
                "reuses",
            ),
            (
                &format!(
                    "[[tenants]]\nid=\"a\"\napi_key_sha256=\"{KEY}\"\nbudget={{tokens=0,window_secs=1}}"
                ),
                "budget",
            ),
            (
                &format!(
                    "[[tenants]]\nid=\"a\"\napi_key_sha256=\"{KEY}\"\nrate_limit={{requests_per_minute=0,burst=1}}"
                ),
                "rate_limit",
            ),
            ("[resilience]\nmax_attempts=0", "positive"),
            (
                "[resilience]\nbase_delay_ms=500\nmax_delay_ms=10",
                "max_delay_ms",
            ),
            ("[cache.semantic]\nthreshold=1.5", "threshold"),
            ("[server]\nadmin_key_sha256=\"abc\"", "admin_key"),
        ];
        for (extra, needle) in cases {
            // table headers must come after top-level keys, so append at the end
            let err = parse(extra).unwrap_err().to_string();
            assert!(err.contains(needle), "{extra} -> {err}");
        }
    }

    #[test]
    fn rejects_unknown_fields_and_bad_urls() {
        assert!(matches!(parse("bogus = 1"), Err(ConfigError::Parse { .. })));
        let text = r#"
[[providers]]
name = "u"
kind = "openai_compatible"
base_url = "ftp://x"
"#;
        let err = Config::from_toml(text, Path::new("t"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("http(s)"), "{err}");
        let dup =
            "[[providers]]\nname=\"a\"\nkind=\"mock\"\n[[providers]]\nname=\"a\"\nkind=\"mock\"";
        assert!(
            Config::from_toml(dup, Path::new("t"))
                .unwrap_err()
                .to_string()
                .contains("unique")
        );
    }

    #[test]
    fn load_reports_io_errors() {
        let err = Config::load(Path::new("/definitely/not/here.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    #[test]
    fn pii_labels_are_distinct() {
        let labels: HashSet<_> = PiiKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(labels.len(), PiiKind::ALL.len());
    }
}
