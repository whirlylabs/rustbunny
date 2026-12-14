//! The round trip to the targets, measured as in TCP (RFC 6298): a smoothed average, its
//! variation, and from both the timeout after which an unanswered probe counts as lost.

use std::time::Duration;

/// The timeout until the first answer gives a round trip (RFC 6298).
pub const FIRST_TIMEOUT: Duration = Duration::from_secs(1);
const MIN_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_TIMEOUT: Duration = Duration::from_secs(5);
const CLOCK_GRANULARITY: Duration = Duration::from_millis(1);

pub struct RoundTrip {
    smoothed: Duration,
    variation: Duration,
    timeout: Duration,
}

impl RoundTrip {
    pub fn new(first: Duration) -> RoundTrip {
        let mut round_trip = RoundTrip { smoothed: first, variation: first / 2, timeout: MIN_TIMEOUT };
        round_trip.timeout = round_trip.computed_timeout();
        round_trip
    }

    pub fn sample(&mut self, measured: Duration) {
        let difference = abs_difference(self.smoothed, measured);
        self.variation = self.variation * 3 / 4 + difference / 4;
        self.smoothed = self.smoothed * 7 / 8 + measured / 8;
        self.timeout = self.computed_timeout();
    }

    /// After a loss, wait twice as long until the next answer gives a new sample.
    pub fn back_off(&mut self) {
        self.timeout = (self.timeout * 2).min(MAX_TIMEOUT);
    }

    pub fn smoothed(&self) -> Duration {
        self.smoothed
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn computed_timeout(&self) -> Duration {
        let timeout = self.smoothed + (self.variation * 4).max(CLOCK_GRANULARITY);
        timeout.clamp(MIN_TIMEOUT, MAX_TIMEOUT)
    }
}

fn abs_difference(first: Duration, second: Duration) -> Duration {
    if first > second {
        first - second
    } else {
        second - first
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn the_timeout_follows_rfc_6298_within_its_bounds() {
        let mut round_trip = RoundTrip::new(ms(100));
        assert_eq!(round_trip.timeout(), ms(300)); // 100 + 4 × 50
        round_trip.sample(ms(100));
        assert_eq!(round_trip.timeout(), ms(250)); // variation 37.5
        assert_eq!(RoundTrip::new(ms(1)).timeout(), MIN_TIMEOUT);
        assert_eq!(RoundTrip::new(ms(4000)).timeout(), MAX_TIMEOUT);
    }

    #[test]
    fn a_loss_doubles_the_timeout_up_to_the_maximum() {
        let mut round_trip = RoundTrip::new(ms(100));
        round_trip.back_off();
        assert_eq!(round_trip.timeout(), ms(600));
        for _ in 0..10 {
            round_trip.back_off();
        }
        assert_eq!(round_trip.timeout(), MAX_TIMEOUT);
    }
}
