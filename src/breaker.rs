//! Circuit breaker with closed / open / half-open states.
//!
//! A [`Permit`] is handed out for every call. The caller must report the outcome with
//! [`Permit::success`] or [`Permit::failure`]; dropping a permit unreported (for
//! example because a hedged request was cancelled) is neutral and does not count
//! against the provider.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Consecutive failures that trip the breaker.
    pub failure_threshold: u32,
    /// How long it stays open before allowing probes.
    pub open_for: Duration,
    /// Concurrent trial calls allowed while half-open.
    pub half_open_probes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_gauge(self) -> i64 {
        match self {
            BreakerState::Closed => 0,
            BreakerState::HalfOpen => 1,
            BreakerState::Open => 2,
        }
    }
}

#[derive(Debug)]
enum Inner {
    Closed { failures: u32 },
    Open { until: Instant },
    HalfOpen { inflight: u32 },
}

#[derive(Debug)]
struct Guarded {
    cfg: BreakerConfig,
    inner: Inner,
}

#[derive(Debug)]
pub struct CircuitBreaker {
    state: Mutex<Guarded>,
}

impl CircuitBreaker {
    pub fn new(cfg: BreakerConfig) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Guarded {
                cfg,
                inner: Inner::Closed { failures: 0 },
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Guarded> {
        // The critical sections never panic; a poisoned lock still holds valid state.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Applies new thresholds without disturbing the current state.
    pub fn reconfigure(&self, cfg: BreakerConfig) {
        self.lock().cfg = cfg;
    }

    pub fn state(&self) -> BreakerState {
        match self.lock().inner {
            Inner::Closed { .. } => BreakerState::Closed,
            Inner::Open { .. } => BreakerState::Open,
            Inner::HalfOpen { .. } => BreakerState::HalfOpen,
        }
    }

    /// Asks permission to call the provider. `Err` carries how long until a retry
    /// makes sense.
    pub fn acquire(self: &Arc<Self>) -> Result<Permit, Duration> {
        let mut g = self.lock();
        let now = Instant::now();
        if let Inner::Open { until } = g.inner {
            if now < until {
                return Err(until - now);
            }
            g.inner = Inner::HalfOpen { inflight: 0 };
        }
        let probes = g.cfg.half_open_probes;
        match &mut g.inner {
            Inner::Closed { .. } => Ok(Permit {
                breaker: Arc::clone(self),
                probe: false,
                done: false,
            }),
            Inner::HalfOpen { inflight } if *inflight < probes => {
                *inflight += 1;
                Ok(Permit {
                    breaker: Arc::clone(self),
                    probe: true,
                    done: false,
                })
            }
            Inner::HalfOpen { .. } => Err(Duration::from_millis(100)),
            Inner::Open { .. } => unreachable!("open state handled above"),
        }
    }

    fn record(&self, probe: bool, ok: bool) {
        let mut g = self.lock();
        let threshold = g.cfg.failure_threshold;
        let open_for = g.cfg.open_for;
        match (&mut g.inner, probe, ok) {
            (Inner::Closed { failures }, false, true) => *failures = 0,
            (Inner::Closed { failures }, false, false) => {
                *failures += 1;
                if *failures >= threshold {
                    g.inner = Inner::Open {
                        until: Instant::now() + open_for,
                    };
                }
            }
            (Inner::HalfOpen { .. }, true, true) => g.inner = Inner::Closed { failures: 0 },
            (Inner::HalfOpen { .. }, true, false) => {
                g.inner = Inner::Open {
                    until: Instant::now() + open_for,
                };
            }
            // Outcome of a call admitted under an earlier state: stale, ignore.
            _ => {}
        }
    }

    fn release_probe(&self) {
        if let Inner::HalfOpen { inflight } = &mut self.lock().inner {
            *inflight = inflight.saturating_sub(1);
        }
    }
}

/// Permission for one upstream call.
#[derive(Debug)]
pub struct Permit {
    breaker: Arc<CircuitBreaker>,
    probe: bool,
    done: bool,
}

impl Permit {
    pub fn success(mut self) {
        self.done = true;
        self.breaker.record(self.probe, true);
    }

    pub fn failure(mut self) {
        self.done = true;
        self.breaker.record(self.probe, false);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if !self.done && self.probe {
            self.breaker.release_probe();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: BreakerConfig = BreakerConfig {
        failure_threshold: 3,
        open_for: Duration::from_secs(10),
        half_open_probes: 1,
    };

    fn trip(b: &Arc<CircuitBreaker>) {
        for _ in 0..3 {
            b.acquire().unwrap().failure();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn opens_after_consecutive_failures_and_rejects() {
        let b = CircuitBreaker::new(CFG);
        b.acquire().unwrap().failure();
        b.acquire().unwrap().success(); // resets the streak
        b.acquire().unwrap().failure();
        b.acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Closed);
        b.acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Open);
        let wait = b.acquire().unwrap_err();
        assert!(wait <= Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn half_open_probe_success_closes() {
        let b = CircuitBreaker::new(CFG);
        trip(&b);
        tokio::time::advance(Duration::from_secs(11)).await;
        let probe = b.acquire().unwrap();
        assert_eq!(b.state(), BreakerState::HalfOpen);
        assert!(b.acquire().is_err(), "only one probe at a time");
        probe.success();
        assert_eq!(b.state(), BreakerState::Closed);
        assert!(b.acquire().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn half_open_probe_failure_reopens() {
        let b = CircuitBreaker::new(CFG);
        trip(&b);
        tokio::time::advance(Duration::from_secs(11)).await;
        b.acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Open);
        assert!(b.acquire().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_probe_frees_its_slot_without_a_verdict() {
        let b = CircuitBreaker::new(CFG);
        trip(&b);
        tokio::time::advance(Duration::from_secs(11)).await;
        drop(b.acquire().unwrap());
        assert_eq!(b.state(), BreakerState::HalfOpen);
        assert!(b.acquire().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_outcomes_are_ignored_and_reconfigure_applies() {
        let b = CircuitBreaker::new(CFG);
        let slow = b.acquire().unwrap(); // admitted while closed
        trip(&b);
        slow.success(); // arrives after the breaker opened
        assert_eq!(b.state(), BreakerState::Open);
        b.reconfigure(BreakerConfig {
            failure_threshold: 1,
            ..CFG
        });
        tokio::time::advance(Duration::from_secs(11)).await;
        b.acquire().unwrap().success();
        b.acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Open);
        assert_eq!(BreakerState::Closed.as_gauge(), 0);
        assert_eq!(BreakerState::HalfOpen.as_gauge(), 1);
        assert_eq!(BreakerState::Open.as_gauge(), 2);
    }
}
