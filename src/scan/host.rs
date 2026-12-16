//! One host of the port scan: its ports (`Progress`), its own triggers, and its cap, the
//! most batches it may have awaiting their trigger. The cap grows only with answers to
//! the host's own triggers; while the host borrows another host's, nothing measures its
//! own limits, so the cap stays where it starts.

use crate::scan::control::Congestion;
use crate::scan::progress::{PortState, Progress};
use crate::scan::triggers::{Trigger, TriggerSet};
use crate::probe::{quality, Answer, Quality};
use crate::round_trip::RoundTrip;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// A probe the host answered before the scan, how well, and after how long if that was
/// measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoundTrigger {
    pub trigger: Trigger,
    pub quality: Quality,
    pub round_trip: Option<Duration>,
}

pub struct Host {
    address: Ipv4Addr,
    progress: Progress,
    triggers: TriggerSet<Trigger>,
    cap: Congestion,
}

impl Host {
    pub fn new(address: Ipv4Addr, ports: Vec<u16>, max_tries: u32, found: Option<FoundTrigger>) -> Host {
        let mut triggers = TriggerSet::new();
        let mut round_trip = None;
        if let Some(found) = found {
            triggers.add(found.trigger, found.quality);
            round_trip = found.round_trip.map(RoundTrip::new);
        }
        Host {
            address,
            progress: Progress::new(ports, max_tries),
            triggers,
            cap: Congestion::new(round_trip),
        }
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Whether another batch may go out: ports are waiting and the cap allows it.
    pub fn can_send(&self) -> bool {
        self.progress.has_waiting() && self.cap.has_room()
    }

    /// The ports of the next batch, which now awaits its trigger.
    pub fn take_batch(&mut self, size: usize) -> Vec<u16> {
        self.cap.sent();
        self.progress.take(size)
    }

    /// One of the host's own triggers, in turn; None while it has none.
    pub fn own_trigger(&mut self) -> Option<Trigger> {
        self.triggers.next()
    }

    /// A port answered: SYN-ACK means open, RST closed, and the port becomes a trigger.
    /// Returns the trigger it became, with its quality, for the path to borrow.
    pub fn port_answered(&mut self, port: u16, state: PortState) -> Option<(Trigger, Quality)> {
        if !self.progress.was_sent(port) {
            return None;
        }
        self.progress.record(port, state);
        let answer = match state {
            PortState::Open => Answer::SynAck { port },
            PortState::Closed => Answer::Reset { port },
            PortState::Filtered => return None,
        };
        let trigger = (Trigger::Syn(port), quality(answer));
        self.triggers.add(trigger.0, trigger.1);
        Some(trigger)
    }

    /// A batch's trigger came back `round_trip` after it was sent. `own`: it was one of
    /// the host's own triggers, so the answer also tells about the host.
    pub fn trigger_answered(&mut self, own: bool, round_trip: Duration) {
        if own {
            self.cap.answered(round_trip);
        } else {
            self.cap.released();
        }
    }

    /// The batch got through: its silent ports are filtered.
    pub fn delivered(&mut self, ports: &[u16]) {
        self.progress.delivered(ports);
    }

    /// The batch got through close to a lost one, whose burst may have taken some of its
    /// answers: its silent ports go out again.
    pub fn delivered_near_loss(&mut self, ports: &[u16]) {
        self.progress.lost(ports);
    }

    /// A batch sent at `sent` was lost: its silent ports go out again. `blamed`: the loss
    /// is the host's own, which lowers its cap.
    pub fn lost(&mut self, ports: &[u16], blamed: bool, sent: Instant, now: Instant) {
        if blamed {
            self.cap.lost(sent, now);
        } else {
            self.cap.released();
        }
        self.progress.lost(ports);
    }

    /// A batch taken for lost got through after all, `round_trip` after it was sent.
    /// `blamed`: the loss had lowered the host's cap, which is now taken back.
    pub fn late_answer(&mut self, ports: &[u16], blamed: bool, round_trip: Duration) {
        if blamed {
            self.cap.late_answer(round_trip);
        }
        self.progress.taken_back(ports);
    }

    /// The trigger stopped being answered; it is no longer used.
    pub fn trigger_died(&mut self, trigger: Trigger) {
        self.triggers.remove(trigger);
    }

    pub fn has_own_trigger(&self) -> bool {
        !self.triggers.is_empty()
    }

    pub fn has_waiting(&self) -> bool {
        self.progress.has_waiting()
    }

    /// Called once nothing waits and no batch is out: filtered ports may get another try.
    pub fn rescan_filtered(&mut self) {
        self.progress.rescan_filtered();
    }

    /// The timeout of the host's own triggers; None until one was answered.
    pub fn timeout(&self) -> Option<Duration> {
        if self.cap.smoothed().is_none() {
            return None;
        }
        Some(self.cap.timeout())
    }

    pub fn smoothed(&self) -> Option<Duration> {
        self.cap.smoothed()
    }

    pub fn results(&self) -> &BTreeMap<u16, PortState> {
        self.progress.results()
    }

    pub fn is_open(&self, port: u16) -> bool {
        self.progress.results().get(&port) == Some(&PortState::Open)
    }

    pub fn cap(&self) -> usize {
        self.cap.window()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn found() -> FoundTrigger {
        FoundTrigger { trigger: Trigger::Syn(22), quality: 1, round_trip: Some(ms(10)) }
    }

    #[test]
    fn a_host_found_with_a_trigger_starts_with_it_and_its_round_trip() {
        let mut host = Host::new(ADDRESS, vec![1, 2], 3, Some(found()));
        assert!(host.has_own_trigger());
        assert_eq!(host.own_trigger(), Some(Trigger::Syn(22)));
        assert_eq!(host.smoothed(), Some(ms(10)));
        assert!(host.timeout().is_some());
    }

    #[test]
    fn a_host_without_a_trigger_has_no_round_trip_of_its_own() {
        let mut host = Host::new(ADDRESS, vec![1, 2], 3, None);
        assert!(!host.has_own_trigger());
        assert_eq!(host.own_trigger(), None);
        assert_eq!(host.timeout(), None);
    }

    #[test]
    fn only_answers_to_its_own_triggers_raise_the_cap() {
        let mut host = Host::new(ADDRESS, (1..=100).collect(), 3, None);
        host.take_batch(10);
        assert!(!host.can_send());
        host.trigger_answered(false, ms(10));
        assert_eq!(host.cap(), 1);
        assert!(host.can_send());
        host.take_batch(10);
        host.trigger_answered(true, ms(10));
        assert_eq!(host.cap(), 2);
    }

    #[test]
    fn an_answering_port_becomes_a_trigger_of_the_host() {
        let mut host = Host::new(ADDRESS, vec![80, 443], 3, None);
        host.take_batch(2);
        assert_eq!(host.port_answered(443, PortState::Closed), Some((Trigger::Syn(443), 0)));
        assert_eq!(host.own_trigger(), Some(Trigger::Syn(443)));
        assert_eq!(host.port_answered(80, PortState::Open), Some((Trigger::Syn(80), 1)));
        assert_eq!(host.port_answered(8080, PortState::Open), None);
    }

    #[test]
    fn only_a_loss_blamed_on_the_host_lowers_its_cap() {
        let start = Instant::now();
        let mut host = Host::new(ADDRESS, (1..=100).collect(), 3, Some(found()));
        for _ in 0..3 {
            host.take_batch(10);
            host.trigger_answered(true, ms(10));
        }
        assert_eq!(host.cap(), 4);
        let batch = host.take_batch(10);
        host.lost(&batch, false, start, start + ms(100));
        assert_eq!(host.cap(), 4);
        let batch = host.take_batch(10);
        host.lost(&batch, true, start, start + ms(100));
        assert_eq!(host.cap(), 2);
        host.late_answer(&batch, true, ms(120));
        assert_eq!(host.cap(), 4);
    }

    #[test]
    fn a_dead_trigger_is_no_longer_used() {
        let mut host = Host::new(ADDRESS, vec![1], 3, Some(found()));
        host.trigger_died(Trigger::Syn(22));
        assert!(!host.has_own_trigger());
    }
}
