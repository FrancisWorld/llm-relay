//! Retry delays: exponential backoff with full jitter.
//!
//! "Full jitter" draws the delay uniformly from `[0, min(max, base * 2^n)]`, which
//! spreads retry storms better than a fixed or lightly jittered schedule. An upstream
//! `Retry-After` is honoured as a floor, but never beyond the configured maximum so a
//! misbehaving provider cannot park a request forever.

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts per route, first try included.
    pub max_attempts: u32,
    pub base: Duration,
    pub max: Duration,
}

impl RetryPolicy {
    /// Delay before retry number `retry` (1 = the first retry). `sample` is a uniform
    /// random number in `[0, 1)`, injected so the schedule is testable.
    pub fn delay(&self, retry: u32, sample: f64, retry_after: Option<Duration>) -> Duration {
        let exp = self.base.saturating_mul(
            1u32.checked_shl(retry.saturating_sub(1))
                .unwrap_or(u32::MAX),
        );
        let ceiling = exp.min(self.max);
        let jittered = ceiling.mul_f64(sample.clamp(0.0, 1.0));
        match retry_after {
            Some(hint) => jittered.max(hint.min(self.max)),
            None => jittered,
        }
    }

    /// Same as [`delay`](Self::delay) with a fresh random sample.
    pub fn next_delay(&self, retry: u32, retry_after: Option<Duration>) -> Duration {
        self.delay(retry, fastrand::f64(), retry_after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: RetryPolicy = RetryPolicy {
        max_attempts: 4,
        base: Duration::from_millis(100),
        max: Duration::from_millis(1_000),
    };

    #[test]
    fn ceiling_doubles_then_caps() {
        assert_eq!(P.delay(1, 1.0, None), Duration::from_millis(100));
        assert_eq!(P.delay(2, 1.0, None), Duration::from_millis(200));
        assert_eq!(P.delay(3, 1.0, None), Duration::from_millis(400));
        assert_eq!(P.delay(5, 1.0, None), Duration::from_millis(1_000));
        assert_eq!(P.delay(200, 1.0, None), Duration::from_millis(1_000));
    }

    #[test]
    fn jitter_scales_between_zero_and_ceiling() {
        assert_eq!(P.delay(3, 0.0, None), Duration::ZERO);
        assert_eq!(P.delay(3, 0.5, None), Duration::from_millis(200));
        assert_eq!(P.delay(3, 7.0, None), Duration::from_millis(400));
    }

    #[test]
    fn retry_after_is_a_floor_capped_by_max() {
        let hint = Some(Duration::from_millis(600));
        assert_eq!(P.delay(1, 0.5, hint), Duration::from_millis(600));
        assert_eq!(
            P.delay(1, 0.5, Some(Duration::from_secs(60))),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn random_delays_stay_within_bounds() {
        for retry in 1..8 {
            for _ in 0..50 {
                assert!(P.next_delay(retry, None) <= P.max);
            }
        }
    }
}
