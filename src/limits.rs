//! Per-tenant token budgets and request rate limits.
//!
//! # Budget accounting
//!
//! A budget is a fixed window (aligned to the Unix epoch) with a token allowance.
//! Admission is *reserve, then settle*: before calling upstream the gateway reserves
//! the worst case (estimated prompt + `max_tokens`) and afterwards settles to the real
//! usage. Reservation is a check-and-add under one lock, so N concurrent requests can
//! never collectively admit more than the allowance; the race test in
//! `tests/budget_races.rs` hammers exactly this. Dropping an unsettled [`Reservation`]
//! refunds it in full, which makes early returns and cancelled futures leak-free.
//!
//! # Rate limiting
//!
//! A classic token bucket: `burst` capacity refilled at `requests_per_minute / 60`
//! per second.
//!
//! # Reload
//!
//! Limits are part of an immutable configuration snapshot. [`Limits::build`] derives the
//! next snapshot's limits from the previous one: budgets and buckets keep sharing the
//! same live state (so usage and fill level survive a reload) while carrying their own,
//! immutable configuration. Nothing the running snapshot uses is mutated, which is what
//! lets the whole snapshot be swapped in one atomic step.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

use crate::clock::UnixClock;
use crate::config::{BudgetConfig, RateLimitConfig, TenantConfig};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a reservation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetExceeded {
    pub requested: u64,
    pub remaining: u64,
    pub limit: u64,
    /// Seconds until the current window ends.
    pub retry_after: Duration,
    /// The request alone is larger than the whole allowance, so waiting cannot help.
    pub exceeds_window: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub limit: u64,
    pub used: u64,
    pub window_secs: u64,
    pub window_ends_at: u64,
}

/// Live usage of a budget, shared by every snapshot that refers to the same tenant.
#[derive(Debug)]
struct Usage {
    window: u64,
    used: u64,
}

/// Token allowance for one tenant.
pub struct Budget {
    cfg: BudgetConfig,
    usage: Arc<Mutex<Usage>>,
    clock: UnixClock,
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Budget")
            .field("cfg", &self.cfg)
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

impl Budget {
    pub fn new(cfg: BudgetConfig, clock: UnixClock) -> Arc<Self> {
        let window = clock() / cfg.window_secs;
        Arc::new(Self {
            cfg,
            usage: Arc::new(Mutex::new(Usage { window, used: 0 })),
            clock,
        })
    }

    /// A budget with new limits over the same live usage. Changing the window length
    /// starts a fresh window instead (the old usage was counted in different units).
    pub fn with_config(&self, cfg: BudgetConfig) -> Arc<Self> {
        if cfg.window_secs != self.cfg.window_secs {
            return Self::new(cfg, Arc::clone(&self.clock));
        }
        Arc::new(Self {
            cfg,
            usage: Arc::clone(&self.usage),
            clock: Arc::clone(&self.clock),
        })
    }

    /// Rolls the window forward if needed and returns the usage guard.
    fn current(&self) -> MutexGuard<'_, Usage> {
        let mut u = lock(&self.usage);
        let window = (self.clock)() / self.cfg.window_secs;
        if window != u.window {
            u.window = window;
            u.used = 0;
        }
        u
    }

    /// Adds usage recovered from the audit log at start-up.
    pub fn seed(&self, used: u64) {
        let mut u = self.current();
        u.used = u.used.saturating_add(used);
    }

    /// Start of the current window (Unix seconds).
    pub fn window_start(&self) -> u64 {
        self.current().window * self.cfg.window_secs
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let u = self.current();
        BudgetSnapshot {
            limit: self.cfg.tokens,
            used: u.used,
            window_secs: self.cfg.window_secs,
            window_ends_at: (u.window + 1) * self.cfg.window_secs,
        }
    }

    /// Atomically checks the allowance and reserves `tokens` from it.
    pub fn try_reserve(self: &Arc<Self>, tokens: u64) -> Result<Reservation, BudgetExceeded> {
        let mut u = self.current();
        let remaining = self.cfg.tokens.saturating_sub(u.used);
        if tokens > remaining {
            let ends = (u.window + 1) * self.cfg.window_secs;
            return Err(BudgetExceeded {
                requested: tokens,
                remaining,
                limit: self.cfg.tokens,
                retry_after: Duration::from_secs(ends.saturating_sub((self.clock)())),
                exceeds_window: tokens > self.cfg.tokens,
            });
        }
        u.used += tokens;
        Ok(Reservation {
            budget: Arc::clone(self),
            window: u.window,
            reserved: tokens,
            settled: false,
        })
    }

    fn adjust(&self, window: u64, reserved: u64, actual: u64) {
        let mut u = lock(&self.usage);
        // A window rollover already discarded the reservation along with the old usage.
        if u.window == window {
            u.used = u.used.saturating_sub(reserved).saturating_add(actual);
        }
    }
}

/// Tokens held against a budget until the request finishes.
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<Budget>,
    window: u64,
    reserved: u64,
    settled: bool,
}

impl Reservation {
    pub fn reserved(&self) -> u64 {
        self.reserved
    }

    /// Replaces the reservation with the tokens actually consumed. Consumption above
    /// the reservation (a provider overshooting `max_tokens`) is charged in full.
    pub fn settle(mut self, actual: u64) {
        self.settled = true;
        self.budget.adjust(self.window, self.reserved, actual);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.settled {
            self.budget.adjust(self.window, self.reserved, 0);
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Token-bucket request limiter.
#[derive(Debug)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    bucket: Arc<Mutex<Bucket>>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            bucket: Arc::new(Mutex::new(Bucket {
                tokens: f64::from(cfg.burst),
                last: Instant::now(),
            })),
        }
    }

    /// A limiter with new limits over the same bucket, so the fill level is kept.
    pub fn with_config(&self, cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            bucket: Arc::clone(&self.bucket),
        }
    }

    /// Takes one request slot, or says how long until one is available.
    pub fn try_acquire(&self) -> Result<(), Duration> {
        let mut b = lock(&self.bucket);
        let now = Instant::now();
        let per_sec = f64::from(self.cfg.requests_per_minute) / 60.0;
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * per_sec).min(f64::from(self.cfg.burst));
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - b.tokens) / per_sec))
        }
    }
}

/// Limits of one tenant.
#[derive(Debug, Default)]
pub struct TenantLimits {
    pub budget: Option<Arc<Budget>>,
    pub rate: Option<Arc<RateLimiter>>,
}

/// All tenants' limits for one configuration snapshot.
#[derive(Debug, Default)]
pub struct Limits {
    tenants: HashMap<String, Arc<TenantLimits>>,
}

impl Limits {
    /// Derives limits for `tenants`, reusing live state from `prev` where the tenant
    /// (and its budget / rate limit) already existed. Returns the ids whose budget is
    /// brand new and should be seeded from the audit log.
    pub fn build(
        prev: Option<&Limits>,
        tenants: &[TenantConfig],
        clock: &UnixClock,
    ) -> (Self, Vec<String>) {
        let mut map = HashMap::new();
        let mut fresh = Vec::new();
        for t in tenants {
            let old = prev.and_then(|p| p.tenants.get(&t.id));
            let budget = t
                .budget
                .map(|cfg| match old.and_then(|o| o.budget.as_ref()) {
                    Some(b) => {
                        let next = b.with_config(cfg);
                        if cfg.window_secs != b.cfg.window_secs {
                            fresh.push(t.id.clone());
                        }
                        next
                    }
                    None => {
                        fresh.push(t.id.clone());
                        Budget::new(cfg, Arc::clone(clock))
                    }
                });
            let rate = t.rate_limit.map(|cfg| {
                Arc::new(match old.and_then(|o| o.rate.as_ref()) {
                    Some(r) => r.with_config(cfg),
                    None => RateLimiter::new(cfg),
                })
            });
            map.insert(t.id.clone(), Arc::new(TenantLimits { budget, rate }));
        }
        (Self { tenants: map }, fresh)
    }

    pub fn get(&self, tenant: &str) -> Option<Arc<TenantLimits>> {
        self.tenants.get(tenant).cloned()
    }

    pub fn len(&self) -> usize {
        self.tenants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tenants.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn clock(t: &Arc<AtomicU64>) -> UnixClock {
        let t = Arc::clone(t);
        Arc::new(move || t.load(Ordering::SeqCst))
    }

    fn budget(tokens: u64, window_secs: u64, t: &Arc<AtomicU64>) -> Arc<Budget> {
        Budget::new(
            BudgetConfig {
                tokens,
                window_secs,
            },
            clock(t),
        )
    }

    #[test]
    fn reserve_settle_and_refund() {
        let t = Arc::new(AtomicU64::new(1_000));
        let b = budget(100, 60, &t);
        let r = b.try_reserve(60).unwrap();
        assert_eq!(r.reserved(), 60);
        assert_eq!(b.snapshot().used, 60);
        r.settle(25);
        assert_eq!(b.snapshot().used, 25);
        drop(b.try_reserve(70).unwrap()); // unsettled -> refunded
        assert_eq!(b.snapshot().used, 25);
        // overshoot is charged in full
        b.try_reserve(10).unwrap().settle(40);
        assert_eq!(b.snapshot().used, 65);
    }

    #[test]
    fn rejects_when_over_and_explains() {
        let t = Arc::new(AtomicU64::new(1_000));
        let b = budget(100, 60, &t);
        let _held = b.try_reserve(90).unwrap();
        let err = b.try_reserve(20).unwrap_err();
        assert_eq!(err.remaining, 10);
        assert!(!err.exceeds_window);
        assert_eq!(err.retry_after, Duration::from_secs(20)); // 1_000 -> window ends at 1_020
        let err = b.try_reserve(101).unwrap_err();
        assert!(err.exceeds_window);
    }

    #[test]
    fn window_rollover_resets_usage_and_ignores_stale_settles() {
        let t = Arc::new(AtomicU64::new(1_000));
        let b = budget(100, 60, &t);
        let old = b.try_reserve(80).unwrap();
        t.store(1_030, Ordering::SeqCst); // new 60s window (1_020..1_080)
        assert_eq!(b.snapshot().used, 0);
        let fresh = b.try_reserve(50).unwrap();
        old.settle(80); // belongs to the previous window: must not touch the new one
        assert_eq!(b.snapshot().used, 50);
        fresh.settle(50);
        assert_eq!(b.window_start(), 1_020);
        assert_eq!(b.snapshot().window_ends_at, 1_080);
    }

    #[test]
    fn with_config_shares_usage_without_touching_the_original() {
        let t = Arc::new(AtomicU64::new(0));
        let b = budget(100, 60, &t);
        b.seed(30);
        let bigger = b.with_config(BudgetConfig {
            tokens: 200,
            window_secs: 60,
        });
        assert_eq!((bigger.snapshot().used, bigger.snapshot().limit), (30, 200));
        assert_eq!(
            b.snapshot().limit,
            100,
            "the running snapshot keeps its own limit"
        );
        bigger.try_reserve(10).unwrap().settle(10);
        assert_eq!(b.snapshot().used, 40, "usage is shared");
        let rewindowed = b.with_config(BudgetConfig {
            tokens: 200,
            window_secs: 120,
        });
        assert_eq!(
            rewindowed.snapshot().used,
            0,
            "a new window length starts a new window"
        );
        assert_eq!(b.snapshot().used, 40);
    }

    #[tokio::test(start_paused = true)]
    async fn bucket_allows_burst_then_refills() {
        let r = RateLimiter::new(RateLimitConfig {
            requests_per_minute: 60,
            burst: 2,
        });
        assert!(r.try_acquire().is_ok());
        assert!(r.try_acquire().is_ok());
        let wait = r.try_acquire().unwrap_err();
        assert!(wait <= Duration::from_secs(1) && wait > Duration::ZERO);
        tokio::time::advance(Duration::from_millis(1_100)).await;
        assert!(r.try_acquire().is_ok());
        assert!(r.try_acquire().is_err());
        let smaller = r.with_config(RateLimitConfig {
            requests_per_minute: 60,
            burst: 1,
        });
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(smaller.try_acquire().is_ok());
        assert!(smaller.try_acquire().is_err(), "burst shrank to 1");
    }

    fn tenant(
        id: &str,
        budget: Option<BudgetConfig>,
        rate: Option<RateLimitConfig>,
    ) -> TenantConfig {
        TenantConfig {
            id: id.into(),
            api_key_hmac: "0".repeat(64),
            allowed_models: vec![],
            budget,
            rate_limit: rate,
        }
    }

    #[test]
    fn limits_carry_state_forward_without_mutating_the_previous_snapshot() {
        let t = Arc::new(AtomicU64::new(0));
        let c = clock(&t);
        let b = BudgetConfig {
            tokens: 100,
            window_secs: 60,
        };
        let r = RateLimitConfig {
            requests_per_minute: 60,
            burst: 3,
        };
        let (v1, fresh) = Limits::build(
            None,
            &[tenant("a", Some(b), Some(r)), tenant("b", None, None)],
            &c,
        );
        assert_eq!(fresh, vec!["a"]);
        v1.get("a")
            .unwrap()
            .budget
            .as_ref()
            .unwrap()
            .try_reserve(40)
            .unwrap()
            .settle(40);

        let b2 = BudgetConfig {
            tokens: 500,
            window_secs: 60,
        };
        let (v2, fresh) = Limits::build(
            Some(&v1),
            &[tenant("a", Some(b2), Some(r)), tenant("c", Some(b), None)],
            &c,
        );
        assert_eq!(fresh, vec!["c"]);
        let snap = v2.get("a").unwrap().budget.as_ref().unwrap().snapshot();
        assert_eq!((snap.used, snap.limit), (40, 500));
        assert_eq!(
            v1.get("a")
                .unwrap()
                .budget
                .as_ref()
                .unwrap()
                .snapshot()
                .limit,
            100
        );
        assert!(
            v2.get("b").is_none(),
            "removed tenants disappear from the new snapshot only"
        );
        assert!(v1.get("b").is_some());
        assert!(v2.get("c").unwrap().rate.is_none());
        let (v3, _) = Limits::build(Some(&v2), &[tenant("a", None, None)], &c);
        assert!(v3.get("a").unwrap().budget.is_none());
        assert_eq!((v3.len(), v3.is_empty()), (1, false));
        // a different window length is a fresh budget and is re-seeded
        let (_, fresh) = Limits::build(
            Some(&v1),
            &[tenant(
                "a",
                Some(BudgetConfig {
                    tokens: 100,
                    window_secs: 120,
                }),
                None,
            )],
            &c,
        );
        assert_eq!(fresh, vec!["a"]);
    }
}
