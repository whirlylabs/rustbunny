//! A cap on packets per second, as a token bucket: tokens come in at the rate, up to a
//! burst, and each packet sent takes one. It starts full.

use std::time::{Duration, Instant};

pub struct RateLimit {
    per_second: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl RateLimit {
    /// `burst`: the most packets that may go out at once after a pause.
    pub fn new(per_second: u32, burst: usize, now: Instant) -> RateLimit {
        let burst = burst as f64;
        RateLimit { per_second: f64::from(per_second), burst, tokens: burst, last: now }
    }

    /// How many packets may go out now.
    pub fn available(&mut self, now: Instant) -> usize {
        self.refill(now);
        self.tokens.floor() as usize
    }

    pub fn spend(&mut self, packets: usize) {
        self.tokens -= packets as f64;
    }

    /// How long until `packets` may go out; zero if they may now.
    pub fn wait_for(&mut self, packets: usize, now: Instant) -> Duration {
        self.refill(now);
        let missing = packets as f64 - self.tokens;
        if missing <= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(missing / self.per_second)
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        self.last = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn a_full_bucket_allows_a_burst_then_refills_at_the_rate() {
        let start = Instant::now();
        let mut limit = RateLimit::new(1000, 11, start);
        assert_eq!(limit.available(start), 11);
        limit.spend(11);
        assert_eq!(limit.available(start), 0);
        assert_eq!(limit.wait_for(11, start), ms(11));
        assert_eq!(limit.available(start + ms(5)), 5);
        assert_eq!(limit.wait_for(11, start + ms(5)), ms(6));
    }

    #[test]
    fn tokens_do_not_pile_up_beyond_the_burst() {
        let start = Instant::now();
        let mut limit = RateLimit::new(1000, 11, start);
        assert_eq!(limit.available(start + ms(10_000)), 11);
        assert_eq!(limit.wait_for(11, start + ms(10_000)), Duration::ZERO);
    }
}
