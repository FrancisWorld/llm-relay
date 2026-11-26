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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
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

#[derive(Debug)]
struct BudgetState {
    cfg: BudgetConfig,
    window: u64,
    used: u64,
}

/// Token allowance for one tenant.
pub struct Budget {
    state: Mutex<BudgetState>,
    clock: UnixClock,
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Budget")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Budget {
    pub fn new(cfg: BudgetConfig, clock: UnixClock) -> Arc<Self> {
        let window = clock() / cfg.window_secs;
        Arc::new(Self {
            state: Mutex::new(BudgetState {
                cfg,
                window,
                used: 0,
            }),
            clock,
        })
    }

    /// Rolls the window forward if needed. Returns the guard with a current window.
    fn current(&self) -> MutexGuard<'_, BudgetState> {
        let mut s = lock(&self.state);
        let window = (self.clock)() / s.cfg.window_secs;
        if window != s.window {
            s.window = window;
            s.used = 0;
        }
        s
    }

    /// Applies new limits in place; usage already recorded in the window is kept.
    pub fn reconfigure(&self, cfg: BudgetConfig) {
        let mut s = lock(&self.state);
        if s.cfg.window_secs != cfg.window_secs {
            s.window = (self.clock)() / cfg.window_secs;
            s.used = 0;
        }
        s.cfg = cfg;
    }

    /// Adds usage recovered from the audit log at start-up.
    pub fn seed(&self, used: u64) {
        let mut s = self.current();
        s.used = s.used.saturating_add(used);
    }

    /// Start of the current window (Unix seconds).
    pub fn window_start(&self) -> u64 {
        let s = self.current();
        s.window * s.cfg.window_secs
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let s = self.current();
        BudgetSnapshot {
            limit: s.cfg.tokens,
            used: s.used,
            window_secs: s.cfg.window_secs,
            window_ends_at: (s.window + 1) * s.cfg.window_secs,
        }
    }

    /// Atomically checks the allowance and reserves `tokens` from it.
    pub fn try_reserve(self: &Arc<Self>, tokens: u64) -> Result<Reservation, BudgetExceeded> {
        let mut s = self.current();
        let remaining = s.cfg.tokens.saturating_sub(s.used);
        if tokens > remaining {
            let ends = (s.window + 1) * s.cfg.window_secs;
            return Err(BudgetExceeded {
                requested: tokens,
                remaining,
                limit: s.cfg.tokens,
                retry_after: Duration::from_secs(ends.saturating_sub((self.clock)())),
                exceeds_window: tokens > s.cfg.tokens,
            });
        }
        s.used += tokens;
        Ok(Reservation {
            budget: Arc::clone(self),
            window: s.window,
            reserved: tokens,
            settled: false,
        })
    }

    fn adjust(&self, window: u64, reserved: u64, actual: u64) {
        let mut s = lock(&self.state);
        // A window rollover already discarded the reservation along with the old usage.
        if s.window == window {
            s.used = s.used.saturating_sub(reserved).saturating_add(actual);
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
    cfg: RateLimitConfig,
    tokens: f64,
    last: Instant,
}

/// Token-bucket request limiter.
#[derive(Debug)]
pub struct RateLimiter {
    bucket: Mutex<Bucket>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            bucket: Mutex::new(Bucket {
                cfg,
                tokens: f64::from(cfg.burst),
                last: Instant::now(),
            }),
        }
    }

    pub fn reconfigure(&self, cfg: RateLimitConfig) {
        let mut b = lock(&self.bucket);
        b.tokens = b.tokens.min(f64::from(cfg.burst));
        b.cfg = cfg;
    }

    /// Takes one request slot, or says how long until one is available.
    pub fn try_acquire(&self) -> Result<(), Duration> {
        let mut b = lock(&self.bucket);
        let now = Instant::now();
        let per_sec = f64::from(b.cfg.requests_per_minute) / 60.0;
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * per_sec).min(f64::from(b.cfg.burst));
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

/// All tenants' limits, reconcilable against a freshly loaded config.
pub struct LimitRegistry {
    clock: UnixClock,
    tenants: RwLock<HashMap<String, Arc<TenantLimits>>>,
}

impl LimitRegistry {
    pub fn new(clock: UnixClock) -> Self {
        Self {
            clock,
            tenants: RwLock::new(HashMap::new()),
        }
    }

    /// Creates, updates in place or removes limits so they match `tenants`. Existing
    /// usage and bucket levels survive a reload; only the limits change. Returns the
    /// ids whose budget was newly created (callers seed those from the audit log).
    pub fn sync(&self, tenants: &[TenantConfig]) -> Vec<String> {
        let mut map = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        map.retain(|id, _| tenants.iter().any(|t| &t.id == id));
        let mut fresh = Vec::new();
        for t in tenants {
            let old_budget = map.get(&t.id).and_then(|o| o.budget.clone());
            let old_rate = map.get(&t.id).and_then(|o| o.rate.clone());
            let budget = match (old_budget, t.budget) {
                (Some(b), Some(cfg)) => {
                    b.reconfigure(cfg);
                    Some(b)
                }
                (None, Some(cfg)) => {
                    fresh.push(t.id.clone());
                    Some(Budget::new(cfg, Arc::clone(&self.clock)))
                }
                (_, None) => None,
            };
            let rate = match (old_rate, t.rate_limit) {
                (Some(r), Some(cfg)) => {
                    r.reconfigure(cfg);
                    Some(r)
                }
                (None, Some(cfg)) => Some(Arc::new(RateLimiter::new(cfg))),
                (_, None) => None,
            };
            map.insert(t.id.clone(), Arc::new(TenantLimits { budget, rate }));
        }
        fresh
    }

    pub fn get(&self, tenant: &str) -> Option<Arc<TenantLimits>> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant)
            .cloned()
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
    fn reconfigure_keeps_usage_and_seed_adds_to_it() {
        let t = Arc::new(AtomicU64::new(0));
        let b = budget(100, 60, &t);
        b.seed(30);
        b.reconfigure(BudgetConfig {
            tokens: 200,
            window_secs: 60,
        });
        assert_eq!(b.snapshot().used, 30);
        assert_eq!(b.snapshot().limit, 200);
        b.reconfigure(BudgetConfig {
            tokens: 200,
            window_secs: 120,
        });
        assert_eq!(
            b.snapshot().used,
            0,
            "a new window length starts a new window"
        );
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
        r.reconfigure(RateLimitConfig {
            requests_per_minute: 60,
            burst: 1,
        });
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(r.try_acquire().is_ok());
        assert!(r.try_acquire().is_err(), "burst shrank to 1");
    }

    fn tenant(
        id: &str,
        budget: Option<BudgetConfig>,
        rate: Option<RateLimitConfig>,
    ) -> TenantConfig {
        TenantConfig {
            id: id.into(),
            api_key_sha256: "0".repeat(64),
            allowed_models: vec![],
            budget,
            rate_limit: rate,
        }
    }

    #[test]
    fn registry_reconciles_without_losing_usage() {
        let t = Arc::new(AtomicU64::new(0));
        let reg = LimitRegistry::new(clock(&t));
        let b = BudgetConfig {
            tokens: 100,
            window_secs: 60,
        };
        let r = RateLimitConfig {
            requests_per_minute: 60,
            burst: 3,
        };
        let fresh = reg.sync(&[tenant("a", Some(b), Some(r)), tenant("b", None, None)]);
        assert_eq!(fresh, vec!["a"]);
        let a = reg.get("a").unwrap();
        a.budget
            .as_ref()
            .unwrap()
            .try_reserve(40)
            .unwrap()
            .settle(40);

        let b2 = BudgetConfig {
            tokens: 500,
            window_secs: 60,
        };
        let fresh = reg.sync(&[tenant("a", Some(b2), Some(r)), tenant("c", Some(b), None)]);
        assert_eq!(fresh, vec!["c"]);
        let snap = reg.get("a").unwrap().budget.as_ref().unwrap().snapshot();
        assert_eq!((snap.used, snap.limit), (40, 500));
        assert!(reg.get("b").is_none(), "removed tenants disappear");
        assert!(reg.get("c").unwrap().rate.is_none());
        // dropping a budget from the config removes enforcement
        reg.sync(&[tenant("a", None, None)]);
        assert!(reg.get("a").unwrap().budget.is_none());
    }
}
