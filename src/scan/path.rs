//! One path to the targets: our interface and the next hop. Its hosts share one
//! congestion window and lend each other their triggers. Every batch on the path gets a
//! number in sending order, so that a lost trigger can be blamed: if a batch sent after
//! it has had its trigger answered already, the path was fine and the trigger's host
//! didn't answer; otherwise the path is congested.
//!
//! A burst that swallows a trigger often swallows answers to the ports of the batches
//! sent just before and after it as well, while their own triggers get through. So the
//! path remembers its lost batches, and a batch sent close to one is suspect.

use crate::scan::control::Congestion;
use crate::scan::triggers::{Trigger, TriggerSet};
use crate::probe::Quality;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

/// Who a lost trigger is blamed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    /// The path was fine: the trigger's host didn't answer. `trigger_died`: the trigger
    /// was lost this way too often in a row and is no longer used.
    Host { trigger_died: bool },
    /// The path is congested; its window shrank, once per congestion.
    Path,
}

/// How many batches on either side of a lost one are suspect. In captures of scans over
/// a VPN, the three batches after a lost one held 80–88% of the answers lost while their
/// trigger came back, and the three before it about half of the rest.
const SUSPECT_AROUND_LOSS: u64 = 3;

/// A trigger together with the host it goes to.
pub type HostTrigger = (Ipv4Addr, Trigger);

pub struct Path {
    congestion: Congestion,
    triggers: TriggerSet<HostTrigger>,
    /// How many batches went out on the path: the next batch's number.
    sent: u64,
    /// The highest number of a batch whose trigger came back.
    last_answered: Option<u64>,
    /// The numbers of the batches sent and not closed yet.
    open: BTreeSet<u64>,
    /// The open batches whose trigger has not come back yet: they may still be lost.
    unanswered: BTreeSet<u64>,
    /// The numbers of lost batches that an open or future batch may be close to.
    losses: BTreeSet<u64>,
}

impl Path {
    pub fn new() -> Path {
        Path {
            congestion: Congestion::new(None),
            triggers: TriggerSet::new(),
            sent: 0,
            last_answered: None,
            open: BTreeSet::new(),
            unanswered: BTreeSet::new(),
            losses: BTreeSet::new(),
        }
    }

    pub fn add_trigger(&mut self, host: Ipv4Addr, trigger: Trigger, quality: Quality) {
        self.triggers.add((host, trigger), quality);
    }

    /// A trigger of one of the path's hosts, in turn, for a host without one of its own.
    pub fn borrow_trigger(&mut self) -> Option<HostTrigger> {
        self.triggers.next()
    }

    pub fn has_triggers(&self) -> bool {
        !self.triggers.is_empty()
    }

    pub fn has_room(&self) -> bool {
        self.congestion.has_room()
    }

    /// A batch goes out on the path; returns its number.
    pub fn batch_sent(&mut self) -> u64 {
        let number = self.sent;
        self.sent += 1;
        self.congestion.sent();
        self.open.insert(number);
        self.unanswered.insert(number);
        number
    }

    /// Batch `number` is closed: answered and past its grace, or lost. Losses that no
    /// open or future batch is close to any more are forgotten.
    pub fn closed(&mut self, number: u64) {
        self.open.remove(&number);
        self.unanswered.remove(&number);
        let oldest = self.open.first().copied().unwrap_or(self.sent);
        self.losses = self.losses.split_off(&oldest.saturating_sub(SUSPECT_AROUND_LOSS));
    }

    /// Whether a batch close to `number` still awaits its trigger, so that whether it
    /// was lost is not known yet.
    pub fn waits_for_neighbours(&self, number: u64) -> bool {
        self.unanswered.range(neighbours(number)).any(|other| *other != number)
    }

    /// Whether a batch close to `number` was lost.
    pub fn near_loss(&self, number: u64) -> bool {
        self.losses.range(neighbours(number)).any(|other| *other != number)
    }

    /// The trigger of batch `number` came back `round_trip` after it was sent.
    pub fn trigger_answered(&mut self, number: u64, trigger: HostTrigger, round_trip: Duration) {
        self.unanswered.remove(&number);
        self.congestion.answered(round_trip);
        self.triggers.answered(trigger, number);
        self.note_answer(number);
    }

    /// The trigger of batch `number`, sent at `sent`, was not answered in time.
    pub fn trigger_lost(&mut self, number: u64, trigger: HostTrigger, sent: Instant, now: Instant) -> Loss {
        self.losses.insert(number);
        let later_batch_answered = self.last_answered.is_some_and(|last| last > number);
        if later_batch_answered {
            self.congestion.released();
            let trigger_died = self.triggers.lost(trigger, number);
            return Loss::Host { trigger_died };
        }
        self.congestion.lost(sent, now);
        Loss::Path
    }

    /// A trigger taken for lost came back after all, `round_trip` after it was sent. Only
    /// a loss blamed on the path shrank the window, so only then is that taken back.
    pub fn late_answer(&mut self, number: u64, trigger: HostTrigger, loss: Loss, round_trip: Duration) {
        if loss == Loss::Path {
            self.congestion.late_answer(round_trip);
        }
        self.triggers.answered(trigger, number);
        self.note_answer(number);
    }

    pub fn timeout(&self) -> Duration {
        self.congestion.timeout()
    }

    pub fn smoothed(&self) -> Option<Duration> {
        self.congestion.smoothed()
    }

    fn note_answer(&mut self, number: u64) {
        let highest = self.last_answered.map_or(number, |last| last.max(number));
        self.last_answered = Some(highest);
    }

    /// How many batches may await their trigger now.
    pub fn window(&self) -> usize {
        self.congestion.window()
    }
}

/// The numbers of the batches close to `number`, and `number` itself.
fn neighbours(number: u64) -> RangeInclusive<u64> {
    number.saturating_sub(SUSPECT_AROUND_LOSS)..=number + SUSPECT_AROUND_LOSS
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const SSH_ON_A: HostTrigger = (A, Trigger::Syn(22));
    const SSH_ON_B: HostTrigger = (B, Trigger::Syn(22));

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    /// A path whose window has grown to 4 batches.
    fn path() -> Path {
        let mut path = Path::new();
        path.add_trigger(A, Trigger::Syn(22), 1);
        path.add_trigger(B, Trigger::Syn(22), 1);
        for _ in 0..3 {
            let number = path.batch_sent();
            path.trigger_answered(number, SSH_ON_A, ms(10));
            path.closed(number);
        }
        path
    }

    #[test]
    fn batches_are_numbered_in_sending_order_and_share_the_window() {
        let mut path = path();
        assert_eq!(path.window(), 4);
        let numbers: Vec<u64> = (0..4).map(|_| path.batch_sent()).collect();
        assert_eq!(numbers, vec![3, 4, 5, 6]);
        assert!(!path.has_room());
    }

    #[test]
    fn hosts_lend_their_triggers_in_turn() {
        let mut path = path();
        assert_eq!(path.borrow_trigger(), Some(SSH_ON_A));
        assert_eq!(path.borrow_trigger(), Some(SSH_ON_B));
        assert_eq!(Path::new().borrow_trigger(), None);
    }

    #[test]
    fn a_loss_with_no_later_answer_is_the_paths_and_shrinks_its_window() {
        let start = Instant::now();
        let mut path = path();
        let first = path.batch_sent();
        let second = path.batch_sent();
        assert_eq!(path.trigger_lost(first, SSH_ON_A, start, start + ms(100)), Loss::Path);
        assert_eq!(path.trigger_lost(second, SSH_ON_B, start, start + ms(101)), Loss::Path);
        assert_eq!(path.window(), 2); // once for the one congestion
    }

    #[test]
    fn a_loss_after_which_another_trigger_came_back_is_the_hosts() {
        let start = Instant::now();
        let mut path = path();
        let to_a = path.batch_sent();
        let to_b = path.batch_sent();
        path.trigger_answered(to_b, SSH_ON_B, ms(10));
        assert_eq!(path.trigger_lost(to_a, SSH_ON_A, start, start + ms(100)), Loss::Host { trigger_died: false });
        assert_eq!(path.window(), 5); // grown by B's answer, not shrunk
        assert!(path.has_room());
    }

    #[test]
    fn a_trigger_lost_three_times_while_the_path_is_fine_dies() {
        let start = Instant::now();
        let mut path = path();
        let mut losses = Vec::new();
        for _ in 0..3 {
            let to_a = path.batch_sent();
            let to_b = path.batch_sent();
            path.trigger_answered(to_b, SSH_ON_B, ms(10));
            losses.push(path.trigger_lost(to_a, SSH_ON_A, start, start + ms(100)));
        }
        assert_eq!(
            losses,
            vec![
                Loss::Host { trigger_died: false },
                Loss::Host { trigger_died: false },
                Loss::Host { trigger_died: true }
            ]
        );
        assert_eq!(path.borrow_trigger(), Some(SSH_ON_B));
        assert_eq!(path.borrow_trigger(), Some(SSH_ON_B));
    }

    #[test]
    fn a_trigger_answered_for_a_later_batch_does_not_die_of_earlier_losses() {
        let start = Instant::now();
        let mut path = path();
        let lost: Vec<u64> = (0..3).map(|_| path.batch_sent()).collect();
        let answered = path.batch_sent();
        path.trigger_answered(answered, SSH_ON_A, ms(10));
        for number in lost {
            let loss = path.trigger_lost(number, SSH_ON_A, start, start + ms(100));
            assert_eq!(loss, Loss::Host { trigger_died: false });
        }
        assert_eq!(path.borrow_trigger(), Some(SSH_ON_A));
    }

    #[test]
    fn the_three_batches_on_either_side_of_a_lost_one_wait_for_it_and_are_near_its_loss() {
        let start = Instant::now();
        let mut path = path();
        let numbers: Vec<u64> = (0..9).map(|_| path.batch_sent()).collect();
        let lost = numbers[4];
        for number in &numbers {
            if *number != lost {
                path.trigger_answered(*number, SSH_ON_A, ms(10));
            }
        }
        let waits: Vec<bool> = numbers.iter().map(|number| path.waits_for_neighbours(*number)).collect();
        assert_eq!(waits, vec![false, true, true, true, false, true, true, true, false]);
        path.trigger_lost(lost, SSH_ON_A, start, start + ms(100));
        path.closed(lost);
        assert!(!path.waits_for_neighbours(numbers[3]));
        let near: Vec<bool> = numbers.iter().map(|number| path.near_loss(*number)).collect();
        assert_eq!(near, vec![false, true, true, true, false, true, true, true, false]);
    }

    #[test]
    fn answered_batches_do_not_wait_for_each_other() {
        let mut path = path();
        let first = path.batch_sent();
        let second = path.batch_sent();
        path.trigger_answered(first, SSH_ON_A, ms(10));
        path.trigger_answered(second, SSH_ON_A, ms(10));
        assert!(!path.waits_for_neighbours(first));
        assert!(!path.waits_for_neighbours(second));
    }

    #[test]
    fn a_loss_is_forgotten_once_no_open_batch_is_close_to_it() {
        let start = Instant::now();
        let mut path = path();
        let numbers: Vec<u64> = (0..4).map(|_| path.batch_sent()).collect();
        path.trigger_lost(numbers[0], SSH_ON_A, start, start + ms(100));
        for number in &numbers[..3] {
            path.closed(*number);
        }
        assert!(path.near_loss(numbers[3]));
        path.closed(numbers[3]);
        assert!(path.losses.is_empty());
    }

    #[test]
    fn a_late_answer_takes_back_only_a_reduction_of_the_path() {
        let start = Instant::now();
        let mut path = path();
        let number = path.batch_sent();
        let loss = path.trigger_lost(number, SSH_ON_A, start, start + ms(100));
        assert_eq!(path.window(), 2);
        path.late_answer(number, SSH_ON_A, loss, ms(120));
        assert_eq!(path.window(), 4);

        let mut path = self::path();
        let to_a = path.batch_sent();
        let to_b = path.batch_sent();
        path.trigger_answered(to_b, SSH_ON_B, ms(10));
        let loss = path.trigger_lost(to_a, SSH_ON_A, start, start + ms(100));
        path.late_answer(to_a, SSH_ON_A, loss, ms(120));
        assert_eq!(path.window(), 5);
    }
}
