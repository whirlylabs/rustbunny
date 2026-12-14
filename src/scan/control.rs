//! Congestion control as in TCP: a window of batches in flight that grows while triggers
//! are answered and halves when one is lost.

use crate::round_trip::{RoundTrip, FIRST_TIMEOUT};
use std::time::{Duration, Instant};

const MAX_WINDOW: f64 = 1000.0;

/// The congestion control of one host or one path: how many batches await their
/// trigger's answer, how many may, and the round trip of the triggers, which gives the
/// time after which an unanswered trigger counts as lost.
pub struct Congestion {
    window: Window,
    in_flight: usize,
    /// None until the first answer.
    round_trip: Option<RoundTrip>,
    /// When the window last shrank.
    last_cut: Option<Instant>,
}

impl Congestion {
    pub fn new(round_trip: Option<RoundTrip>) -> Congestion {
        Congestion { window: Window::new(), in_flight: 0, round_trip, last_cut: None }
    }

    pub fn has_room(&self) -> bool {
        self.in_flight < self.window.batches()
    }

    pub fn sent(&mut self) {
        self.in_flight += 1;
    }

    /// A batch's trigger came back `round_trip` after it was sent: the window grows.
    pub fn answered(&mut self, round_trip: Duration) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.window.grow();
        self.sample(round_trip);
    }

    /// A batch stops awaiting its trigger without telling anything about this host or
    /// path, such as when it borrowed another host's trigger.
    pub fn released(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// The trigger of a batch sent at `sent` was lost: the window halves and the timeout
    /// doubles, once per congestion. Batches sent before the last reduction were lost in
    /// the congestion that caused it.
    pub fn lost(&mut self, sent: Instant, now: Instant) {
        self.in_flight = self.in_flight.saturating_sub(1);
        let new_congestion = self.last_cut.map_or(true, |cut| sent >= cut);
        if !new_congestion {
            return;
        }
        self.window.shrink();
        if let Some(round_trip) = &mut self.round_trip {
            round_trip.back_off();
        }
        self.last_cut = Some(now);
    }

    /// A trigger taken for lost came back after all, `round_trip` after it was sent: the
    /// loss was only a late answer, and the last reduction is taken back.
    pub fn late_answer(&mut self, round_trip: Duration) {
        self.window.undo_shrink();
        self.sample(round_trip);
    }

    pub fn timeout(&self) -> Duration {
        self.round_trip.as_ref().map_or(FIRST_TIMEOUT, RoundTrip::timeout)
    }

    pub fn smoothed(&self) -> Option<Duration> {
        self.round_trip.as_ref().map(RoundTrip::smoothed)
    }

    pub fn window(&self) -> usize {
        self.window.batches()
    }

    fn sample(&mut self, measured: Duration) {
        match &mut self.round_trip {
            Some(round_trip) => round_trip.sample(measured),
            None => self.round_trip = Some(RoundTrip::new(measured)),
        }
    }
}

/// How many batches may await their trigger's answer: one more per answer up to the
/// threshold (slow start), then one more per window's worth of answers.
pub struct Window {
    size: f64,
    threshold: f64,
    /// Size and threshold before the last reduction, to undo it.
    before_shrink: Option<(f64, f64)>,
}

impl Window {
    pub fn new() -> Window {
        Window { size: 1.0, threshold: MAX_WINDOW, before_shrink: None }
    }

    pub fn batches(&self) -> usize {
        self.size.floor().max(1.0) as usize
    }

    pub fn grow(&mut self) {
        if self.size < self.threshold {
            self.size += 1.0;
        } else {
            self.size += 1.0 / self.size;
        }
        self.size = self.size.min(MAX_WINDOW);
    }

    pub fn shrink(&mut self) {
        self.before_shrink = Some((self.size, self.threshold));
        self.threshold = (self.size / 2.0).max(1.0);
        self.size = self.threshold;
    }

    /// Takes back the last reduction: the loss that caused it was only a late answer.
    pub fn undo_shrink(&mut self) {
        if let Some((size, threshold)) = self.before_shrink.take() {
            self.size = size;
            self.threshold = threshold;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_doubles_per_round_in_slow_start_and_grows_slowly_after_a_loss() {
        let mut window = Window::new();
        window.grow();
        window.grow();
        window.grow();
        assert_eq!(window.batches(), 4);
        window.shrink();
        assert_eq!(window.batches(), 2);
        window.grow();
        assert_eq!(window.batches(), 2); // 2.5: past the threshold, half a batch per answer
        window.grow();
        assert_eq!(window.batches(), 2); // 2.9
        window.grow();
        assert_eq!(window.batches(), 3);
    }

    #[test]
    fn a_reduction_can_be_taken_back_once() {
        let mut window = Window::new();
        window.grow();
        window.grow();
        window.grow();
        window.shrink();
        window.undo_shrink();
        assert_eq!(window.batches(), 4);
        window.undo_shrink();
        assert_eq!(window.batches(), 4);
    }

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn an_answered_trigger_frees_its_place_and_widens_the_window() {
        let mut congestion = Congestion::new(None);
        congestion.sent();
        assert!(!congestion.has_room());
        congestion.answered(ms(10));
        assert_eq!(congestion.window(), 2);
        congestion.sent();
        congestion.sent();
        assert!(!congestion.has_room());
    }

    #[test]
    fn a_released_batch_frees_its_place_without_widening_the_window() {
        let mut congestion = Congestion::new(None);
        congestion.sent();
        congestion.released();
        assert!(congestion.has_room());
        assert_eq!(congestion.window(), 1);
    }

    #[test]
    fn the_first_answer_gives_the_round_trip_and_until_then_the_timeout_is_a_second() {
        let mut congestion = Congestion::new(None);
        assert_eq!(congestion.timeout(), FIRST_TIMEOUT);
        assert_eq!(congestion.smoothed(), None);
        congestion.sent();
        congestion.answered(ms(100));
        assert_eq!(congestion.smoothed(), Some(ms(100)));
        assert_eq!(congestion.timeout(), ms(300));
    }

    #[test]
    fn losses_in_one_congestion_shrink_the_window_once() {
        let start = Instant::now();
        let mut congestion = Congestion::new(Some(RoundTrip::new(ms(100))));
        for _ in 0..3 {
            congestion.sent();
            congestion.answered(ms(100));
        }
        assert_eq!(congestion.window(), 4);
        congestion.lost(start, start + ms(300));
        congestion.lost(start + ms(10), start + ms(310)); // sent before the cut: same congestion
        assert_eq!(congestion.window(), 2);
        congestion.lost(start + ms(300), start + ms(600)); // sent after it: a new one
        assert_eq!(congestion.window(), 1);
    }

    #[test]
    fn a_late_answer_takes_the_reduction_back() {
        let start = Instant::now();
        let mut congestion = Congestion::new(Some(RoundTrip::new(ms(100))));
        for _ in 0..3 {
            congestion.sent();
            congestion.answered(ms(100));
        }
        congestion.sent();
        congestion.lost(start, start + ms(300));
        congestion.late_answer(ms(350));
        assert_eq!(congestion.window(), 4);
    }

    #[test]
    fn the_window_never_falls_below_one_batch() {
        let mut window = Window::new();
        window.shrink();
        window.shrink();
        assert_eq!(window.batches(), 1);
    }
}
