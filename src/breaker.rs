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

/// A breaker. The state machine is shared between configuration snapshots (so a reload
/// does not close a tripped breaker), while the thresholds are immutable per instance.
#[derive(Debug)]
pub struct CircuitBreaker {
    cfg: BreakerConfig,
    state: Arc<Mutex<Inner>>,
}

impl CircuitBreaker {
    pub fn new(cfg: BreakerConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            state: Arc::new(Mutex::new(Inner::Closed { failures: 0 })),
        })
    }

    /// A breaker with new thresholds over the same live state; `self` is untouched.
    pub fn with_config(&self, cfg: BreakerConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            state: Arc::clone(&self.state),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The critical sections never panic; a poisoned lock still holds valid state.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> BreakerState {
        match *self.lock() {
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
        if let Inner::Open { until } = *g {
            if now < until {
                return Err(until - now);
            }
            *g = Inner::HalfOpen { inflight: 0 };
        }
        let probes = self.cfg.half_open_probes;
        match &mut *g {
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
        let threshold = self.cfg.failure_threshold;
        let open_for = self.cfg.open_for;
        match (&mut *g, probe, ok) {
            (Inner::Closed { failures }, false, true) => *failures = 0,
            (Inner::Closed { failures }, false, false) => {
                *failures += 1;
                if *failures >= threshold {
                    *g = Inner::Open {
                        until: Instant::now() + open_for,
                    };
                }
            }
            (Inner::HalfOpen { .. }, true, true) => *g = Inner::Closed { failures: 0 },
            (Inner::HalfOpen { .. }, true, false) => {
                *g = Inner::Open {
                    until: Instant::now() + open_for,
                };
            }
            // Outcome of a call admitted under an earlier state: stale, ignore.
            _ => {}
        }
    }

    fn release_probe(&self) {
        if let Inner::HalfOpen { inflight } = &mut *self.lock() {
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
        let strict = b.with_config(BreakerConfig {
            failure_threshold: 1,
            ..CFG
        });
        assert_eq!(strict.state(), BreakerState::Open, "state is shared");
        tokio::time::advance(Duration::from_secs(11)).await;
        strict.acquire().unwrap().success();
        strict.acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Open);
        assert_eq!(BreakerState::Closed.as_gauge(), 0);
        assert_eq!(BreakerState::HalfOpen.as_gauge(), 1);
        assert_eq!(BreakerState::Open.as_gauge(), 2);
    }
}
