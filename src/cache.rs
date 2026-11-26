//! Response cache: exact match plus a lexical "semantic-ish" fallback.
//!
//! * **Exact**: SHA-256 over tenant, model, every message and the sampling parameters.
//! * **Semantic-ish**: for requests that share tenant, model, parameters and *everything
//!   except the final user message*, the final messages are compared by Jaccard
//!   similarity of word unigrams and bigrams. This is lexical overlap, not embeddings:
//!   it catches rephrasings that reuse most words ("What is the capital of France?"
//!   vs "what's the capital of france"), nothing deeper. As a guard against the classic
//!   failure of lexical matching, messages whose numbers differ never match.
//!
//! Entries are partitioned by tenant, so one tenant can never be served another's
//! answer. Keys are computed from the *redacted* request, so raw PII is never stored.
//! Eviction is least-recently-used, found by a linear scan: with the default capacity of
//! a thousand entries that is cheaper than maintaining a linked list.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::config::{CacheConfig, CacheMode};
use crate::types::{ChatRequest, FinishReason, Role, Usage};

/// What the cache remembers about a completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCompletion {
    pub text: String,
    pub finish_reason: FinishReason,
    /// Usage of the original upstream call (reported to clients, never billed again).
    pub usage: Usage,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HitKind {
    Exact,
    Semantic(f64),
}

type Key = [u8; 32];

struct Entry {
    value: CachedCompletion,
    expires: Instant,
    last_used: u64,
    context: Key,
    shingles: BTreeSet<u64>,
    numbers: BTreeSet<String>,
}

#[derive(Default)]
struct Store {
    tick: u64,
    entries: HashMap<Key, Entry>,
}

/// The cache. Entries live in a store shared between configuration snapshots so a
/// reload keeps them; the settings are immutable per instance ([`Cache::with_config`]).
pub struct Cache {
    cfg: CacheConfig,
    store: Arc<Mutex<Store>>,
}

impl Cache {
    pub fn new(cfg: CacheConfig) -> Self {
        Self {
            cfg,
            store: Arc::default(),
        }
    }

    /// A cache with new settings over the same entries; `self` is untouched. Turning the
    /// cache off drops its contents by starting from an empty store.
    pub fn with_config(&self, cfg: CacheConfig) -> Self {
        let store = if cfg.enabled {
            Arc::clone(&self.store)
        } else {
            Arc::default()
        };
        Self { cfg, store }
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether this request may be served from / stored in the cache.
    pub fn is_cacheable(&self, req: &ChatRequest) -> bool {
        self.cfg.enabled
            && match self.cfg.mode {
                CacheMode::Always => true,
                CacheMode::DeterministicOnly => req.temperature == Some(0.0),
            }
    }

    pub fn lookup(&self, tenant: &str, req: &ChatRequest) -> Option<(CachedCompletion, HitKind)> {
        let mut g = self.lock();
        if !self.cfg.enabled {
            return None;
        }
        let now = Instant::now();
        g.entries.retain(|_, e| e.expires > now);
        g.tick += 1;
        let tick = g.tick;

        let exact = exact_key(tenant, req);
        if let Some(e) = g.entries.get_mut(&exact) {
            e.last_used = tick;
            return Some((e.value.clone(), HitKind::Exact));
        }
        if !self.cfg.semantic.enabled {
            return None;
        }
        let (context, last) = split_context(tenant, req)?;
        let shingles = shingles(last);
        let numbers = numbers(last);
        if shingles.is_empty() {
            return None;
        }
        let threshold = self.cfg.semantic.threshold;
        let best = g
            .entries
            .iter()
            .filter(|(_, e)| e.context == context && e.numbers == numbers)
            .map(|(k, e)| (*k, jaccard(&shingles, &e.shingles)))
            .filter(|(_, sim)| *sim >= threshold)
            .max_by(|a, b| a.1.total_cmp(&b.1))?;
        let entry = g.entries.get_mut(&best.0)?;
        entry.last_used = tick;
        Some((entry.value.clone(), HitKind::Semantic(best.1)))
    }

    pub fn store(&self, tenant: &str, req: &ChatRequest, value: CachedCompletion) {
        let mut g = self.lock();
        if !self.cfg.enabled {
            return;
        }
        g.tick += 1;
        let tick = g.tick;
        let (context, shingles, numbers) = match split_context(tenant, req) {
            Some((context, last)) => (context, shingles(last), numbers(last)),
            None => ([0; 32], BTreeSet::new(), BTreeSet::new()),
        };
        let expires = Instant::now() + Duration::from_secs(self.cfg.ttl_secs);
        g.entries.insert(
            exact_key(tenant, req),
            Entry {
                value,
                expires,
                last_used: tick,
                context,
                shingles,
                numbers,
            },
        );
        evict_to_capacity(&mut g, self.cfg.max_entries);
    }
}

fn evict_to_capacity(g: &mut Store, max_entries: usize) {
    while g.entries.len() > max_entries {
        let Some(oldest) = g
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| *k)
        else {
            break;
        };
        g.entries.remove(&oldest);
    }
}

fn feed_params(h: &mut Sha256, tenant: &str, req: &ChatRequest) {
    let mut field = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    field(tenant.as_bytes());
    field(req.model.as_bytes());
    field(&req.max_tokens.unwrap_or(0).to_le_bytes());
    field(&req.temperature.unwrap_or(-1.0).to_le_bytes());
    field(&req.top_p.unwrap_or(-1.0).to_le_bytes());
    for s in &req.stop {
        field(s.as_bytes());
    }
}

fn feed_message(h: &mut Sha256, role: Role, content: &str) {
    h.update([role as u8]);
    h.update((content.len() as u64).to_le_bytes());
    h.update(content.as_bytes());
}

fn exact_key(tenant: &str, req: &ChatRequest) -> Key {
    let mut h = Sha256::new();
    h.update(b"exact");
    feed_params(&mut h, tenant, req);
    for m in &req.messages {
        feed_message(&mut h, m.role, &m.content);
    }
    h.finalize().into()
}

/// Splits off the final user message; returns (hash of everything else, that message).
fn split_context<'a>(tenant: &str, req: &'a ChatRequest) -> Option<(Key, &'a str)> {
    let last_idx = req.messages.iter().rposition(|m| m.role == Role::User)?;
    let mut h = Sha256::new();
    h.update(b"context");
    feed_params(&mut h, tenant, req);
    for (i, m) in req.messages.iter().enumerate() {
        if i != last_idx {
            feed_message(&mut h, m.role, &m.content);
        }
    }
    h.update([u8::from(last_idx + 1 == req.messages.len())]);
    Some((h.finalize().into(), req.messages[last_idx].content.as_str()))
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn hash_one<T: Hash + ?Sized>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn shingles(text: &str) -> BTreeSet<u64> {
    let w = words(text);
    let mut set: BTreeSet<u64> = w.iter().map(hash_one).collect();
    set.extend(w.windows(2).map(|p| hash_one(&(&p[0], &p[1]))));
    set
}

fn numbers(text: &str) -> BTreeSet<String> {
    words(text)
        .into_iter()
        .filter(|w| w.chars().any(|c| c.is_ascii_digit()))
        .collect()
}

fn jaccard(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    let inter = a.intersection(b).count() as f64;
    let union = (a.len() + b.len()) as f64 - inter;
    if union == 0.0 { 0.0 } else { inter / union }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SemanticConfig;
    use crate::types::Message;

    fn cfg(semantic: bool) -> CacheConfig {
        CacheConfig {
            enabled: true,
            ttl_secs: 60,
            max_entries: 3,
            mode: CacheMode::DeterministicOnly,
            semantic: SemanticConfig {
                enabled: semantic,
                threshold: 0.7,
            },
        }
    }

    fn req(system: &str, user: &str) -> ChatRequest {
        ChatRequest {
            model: "m".into(),
            messages: vec![
                Message {
                    role: Role::System,
                    content: system.into(),
                },
                Message {
                    role: Role::User,
                    content: user.into(),
                },
            ],
            stream: false,
            max_tokens: None,
            temperature: Some(0.0),
            top_p: None,
            stop: vec![],
            include_usage: false,
        }
    }

    fn value(text: &str) -> CachedCompletion {
        CachedCompletion {
            text: text.into(),
            finish_reason: FinishReason::stop(),
            usage: Usage::new(3, 4),
        }
    }

    #[test]
    fn exact_hit_and_miss_on_any_difference() {
        let c = Cache::new(cfg(false));
        c.store("t", &req("sys", "hello there"), value("A"));
        let (v, kind) = c.lookup("t", &req("sys", "hello there")).unwrap();
        assert_eq!((v.text.as_str(), kind), ("A", HitKind::Exact));
        assert!(c.lookup("t", &req("sys", "hello there!")).is_none());
        assert!(c.lookup("t", &req("other", "hello there")).is_none());
        let mut hot = req("sys", "hello there");
        hot.temperature = Some(0.5);
        assert!(c.lookup("t", &hot).is_none());
        hot.temperature = Some(0.0);
        hot.max_tokens = Some(5);
        assert!(c.lookup("t", &hot).is_none());
    }

    #[test]
    fn tenants_never_share_entries() {
        let c = Cache::new(cfg(true));
        c.store(
            "alice",
            &req("sys", "secret question here"),
            value("alice's answer"),
        );
        assert!(
            c.lookup("bob", &req("sys", "secret question here"))
                .is_none()
        );
        assert!(
            c.lookup("alice", &req("sys", "secret question here"))
                .is_some()
        );
    }

    #[test]
    fn semantic_hit_on_rephrasing_but_not_on_different_numbers_or_context() {
        let c = Cache::new(cfg(true));
        c.store(
            "t",
            &req("sys", "What is the capital of France"),
            value("Paris"),
        );
        let (v, kind) = c
            .lookup("t", &req("sys", "what is the capital of france?"))
            .unwrap();
        assert_eq!(v.text, "Paris");
        assert!(matches!(kind, HitKind::Semantic(s) if s >= 0.7));
        assert!(
            c.lookup("t", &req("sys", "What is the capital of Spain"))
                .is_none()
        );
        assert!(
            c.lookup(
                "t",
                &req("different system", "what is the capital of france")
            )
            .is_none()
        );

        c.store("t", &req("sys", "What is 2 plus 2 exactly"), value("4"));
        assert!(
            c.lookup("t", &req("sys", "What is 2 plus 3 exactly"))
                .is_none()
        );
    }

    #[test]
    fn semantic_disabled_means_exact_only() {
        let c = Cache::new(cfg(false));
        c.store(
            "t",
            &req("sys", "What is the capital of France"),
            value("Paris"),
        );
        assert!(
            c.lookup("t", &req("sys", "what is the capital of france?"))
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn entries_expire() {
        let c = Cache::new(cfg(false));
        c.store("t", &req("s", "q"), value("A"));
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(c.lookup("t", &req("s", "q")).is_some());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(c.lookup("t", &req("s", "q")).is_none());
        assert!(c.is_empty());
    }

    #[test]
    fn evicts_least_recently_used() {
        let c = Cache::new(cfg(false));
        for q in ["a", "b", "c"] {
            c.store("t", &req("s", q), value(q));
        }
        assert!(c.lookup("t", &req("s", "a")).is_some()); // refresh "a"
        c.store("t", &req("s", "d"), value("d"));
        assert_eq!(c.len(), 3);
        assert!(c.lookup("t", &req("s", "b")).is_none(), "b was the oldest");
        assert!(c.lookup("t", &req("s", "a")).is_some());
    }

    #[test]
    fn cacheability_follows_mode_and_enabled_flag() {
        let c = Cache::new(cfg(false));
        let mut r = req("s", "q");
        assert!(c.is_cacheable(&r));
        r.temperature = None;
        assert!(!c.is_cacheable(&r));
        let mut always = cfg(false);
        always.mode = CacheMode::Always;
        let c = c.with_config(always);
        assert!(c.is_cacheable(&r));
        let mut off = cfg(false);
        off.enabled = false;
        c.store("t", &r, value("x"));
        let off_cache = c.with_config(off);
        assert!(!off_cache.is_cacheable(&r));
        assert!(off_cache.is_empty(), "disabling starts from an empty store");
        assert_eq!(c.len(), 1, "the running instance is not mutated");
        off_cache.store("t", &r, value("x"));
        assert!(off_cache.lookup("t", &r).is_none());
    }

    #[test]
    fn shrinking_capacity_evicts() {
        let c = Cache::new(cfg(false));
        for q in ["a", "b", "c"] {
            c.store("t", &req("s", q), value(q));
        }
        let mut small = cfg(false);
        small.max_entries = 1;
        let small = c.with_config(small);
        assert_eq!(
            small.len(),
            3,
            "nothing is evicted until the new instance writes"
        );
        small.store("t", &req("s", "d"), value("d"));
        assert_eq!(small.len(), 1);
    }
}
