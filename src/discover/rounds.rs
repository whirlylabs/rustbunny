//! Sending probes in rounds. Each round sends every probe to every target that has not
//! answered yet, in random order and at a fixed rate, then waits for late answers. A
//! target's first answer counts; it gets no further probes. Two probes to the same target
//! are at least `Settings::spacing` apart, so that its answer to the first can arrive
//! before the second goes out. By default the spacing and the wait after a round are the
//! timeout of the round trip measured from the answers so far.

use crate::random::{self, Random};
use crate::round_trip::{RoundTrip, FIRST_TIMEOUT};
use crate::discover::{Evidence, Found, Settings, Sighting};
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// Sends one probe of the kind `Probe` to a target.
pub trait ProbeSender {
    type Probe: Copy;
    fn send(&self, target: Ipv4Addr, probe: Self::Probe);
}

/// An answer, from whichever address sent it, and when it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    pub address: Ipv4Addr,
    pub evidence: Evidence,
    pub at: Instant,
}

pub fn run<S: ProbeSender>(sender: &S, targets: &[Ipv4Addr], probes: &[S::Probe], answers: &Receiver<Heard>, settings: &Settings) -> Found {
    let mut listener = Listener::new(answers, targets);
    let mut random = Random::new(random::seed());
    let interval = Duration::from_secs(1) / settings.rate;
    for _ in 0..settings.rounds {
        let order = plan_round(targets, probes.len(), &listener.found, &mut random);
        if order.is_empty() {
            break;
        }
        let mut round = Round::new(order);
        let mut next_send = Instant::now();
        loop {
            sleep_until(next_send);
            listener.take(&round);
            let now = Instant::now();
            let spacing = settings.spacing.duration(listener.timeout());
            match round.next(now, &listener.found, spacing) {
                Next::Send(target, probe) => {
                    sender.send(target, probes[probe]);
                    round.sent(target, now);
                    next_send = now + interval;
                }
                Next::WaitUntil(due) => listener.wait_until(due, &round),
                Next::Done => break,
            }
        }
        let wait = settings.wait.duration(listener.timeout());
        listener.wait_until(Instant::now() + wait, &round);
    }
    listener.found
}

fn sleep_until(moment: Instant) {
    let now = Instant::now();
    if moment > now {
        thread::sleep(moment - now);
    }
}

/// The pairs of target and probe index for the next round: every probe for every target
/// that has not answered, in random order, so that no network or router gets a burst.
fn plan_round(targets: &[Ipv4Addr], probe_count: usize, found: &Found, random: &mut Random) -> Vec<(Ipv4Addr, usize)> {
    let mut order = Vec::new();
    for &target in targets {
        if found.contains_key(&target) {
            continue;
        }
        for probe in 0..probe_count {
            order.push((target, probe));
        }
    }
    random.shuffle(&mut order);
    order
}

/// What a round does next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Send(Ipv4Addr, usize),
    /// Every probe left goes to a target probed too recently.
    WaitUntil(Instant),
    Done,
}

/// The probes of one round in the planned order, except that a probe to a target probed
/// less than the spacing ago waits, and the probes after it go first. Probes to targets
/// that have answered are dropped.
struct Round {
    order: std::vec::IntoIter<(Ipv4Addr, usize)>,
    /// Probes put back, by the moment their target may be probed again.
    waiting: BinaryHeap<Reverse<(Instant, Ipv4Addr, usize)>>,
    last_sent: HashMap<Ipv4Addr, Instant>,
}

impl Round {
    fn new(order: Vec<(Ipv4Addr, usize)>) -> Round {
        Round { order: order.into_iter(), waiting: BinaryHeap::new(), last_sent: HashMap::new() }
    }

    /// Probes that have waited long enough go before the rest of the planned order.
    fn next(&mut self, now: Instant, answered: &Found, spacing: Duration) -> Next {
        while let Some(&Reverse((due, target, probe))) = self.waiting.peek() {
            if due > now {
                break;
            }
            self.waiting.pop();
            if let Some(next) = self.take_if_ready(target, probe, now, answered, spacing) {
                return next;
            }
        }
        while let Some((target, probe)) = self.order.next() {
            if let Some(next) = self.take_if_ready(target, probe, now, answered, spacing) {
                return next;
            }
        }
        match self.waiting.peek() {
            Some(&Reverse((due, _, _))) => Next::WaitUntil(due),
            None => Next::Done,
        }
    }

    /// The probe to send now, or nothing if its target has answered (dropped) or was
    /// probed too recently (put back to wait).
    fn take_if_ready(&mut self, target: Ipv4Addr, probe: usize, now: Instant, answered: &Found, spacing: Duration) -> Option<Next> {
        if answered.contains_key(&target) {
            return None;
        }
        if let Some(&last) = self.last_sent.get(&target) {
            let due = last + spacing;
            if due > now {
                self.waiting.push(Reverse((due, target, probe)));
                return None;
            }
        }
        Some(Next::Send(target, probe))
    }

    fn sent(&mut self, target: Ipv4Addr, at: Instant) {
        self.last_sent.insert(target, at);
    }

    fn last_sent(&self, target: Ipv4Addr) -> Option<Instant> {
        self.last_sent.get(&target).copied()
    }
}

/// The answers heard so far, and the round trip measured from them.
struct Listener<'a> {
    answers: &'a Receiver<Heard>,
    wanted: BTreeSet<Ipv4Addr>,
    found: Found,
    /// None until the first answer.
    round_trip: Option<RoundTrip>,
}

impl Listener<'_> {
    fn new<'a>(answers: &'a Receiver<Heard>, targets: &[Ipv4Addr]) -> Listener<'a> {
        Listener {
            answers,
            wanted: targets.iter().copied().collect(),
            found: Found::new(),
            round_trip: None,
        }
    }

    fn timeout(&self) -> Duration {
        match &self.round_trip {
            Some(round_trip) => round_trip.timeout(),
            None => FIRST_TIMEOUT,
        }
    }

    /// Takes the answers that have arrived, without waiting.
    fn take(&mut self, round: &Round) {
        while let Ok(heard) = self.answers.try_recv() {
            self.note(heard, round);
        }
    }

    fn wait_until(&mut self, until: Instant, round: &Round) {
        loop {
            match self.answers.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(heard) => self.note(heard, round),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// A target's first answer is measured from the last probe sent to it. That is the
    /// probe answered as long as probes to a target are a timeout apart; with a shorter
    /// fixed spacing the measurement can come out too short.
    fn note(&mut self, heard: Heard, round: &Round) {
        let mut round_trip = None;
        if let Some(sent) = round.last_sent(heard.address) {
            round_trip = Some(heard.at.saturating_duration_since(sent));
        }
        if !record(heard, round_trip, &self.wanted, &mut self.found) {
            return;
        }
        let Some(measured) = round_trip else {
            return;
        };
        match &mut self.round_trip {
            Some(round_trip) => round_trip.sample(measured),
            None => self.round_trip = Some(RoundTrip::new(measured)),
        }
    }
}

/// Keeps a target's first answer, and says whether this was it. Answers from addresses we
/// didn't probe are ignored.
fn record(heard: Heard, round_trip: Option<Duration>, wanted: &BTreeSet<Ipv4Addr>, found: &mut Found) -> bool {
    if !wanted.contains(&heard.address) || found.contains_key(&heard.address) {
        return false;
    }
    found.insert(heard.address, Sighting { evidence: heard.evidence, round_trip });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::Timing;
    use crate::probe::Answer;
    use std::cell::RefCell;
    use std::sync::mpsc::{self, Sender};

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn heard(address: Ipv4Addr, at: Instant) -> Heard {
        Heard { address, evidence: Evidence::Reply(Answer::EchoReply), at }
    }

    /// Answers probe 1 for even targets, and only in the second round for target 3.
    struct Fake {
        answers: Sender<Heard>,
        sent: RefCell<Vec<(Ipv4Addr, usize)>>,
    }

    impl ProbeSender for Fake {
        type Probe = usize;

        fn send(&self, target: Ipv4Addr, probe: usize) {
            self.sent.borrow_mut().push((target, probe));
            let second_try = self.sent.borrow().iter().filter(|sent| sent.0 == target).count() > 2;
            let even = target.octets()[3] % 2 == 0;
            if probe == 1 && (even || (target == ip(3) && second_try)) {
                self.answers.send(heard(target, Instant::now())).unwrap();
            }
        }
    }

    #[test]
    fn silent_targets_get_further_rounds_and_answered_ones_no_more_probes() {
        let (sender, answers) = mpsc::channel();
        let fake = Fake { answers: sender, sent: RefCell::new(Vec::new()) };
        let settings = Settings { rate: 1_000_000, rounds: 3, wait: Timing::Fixed(ms(5)), spacing: Timing::Fixed(Duration::ZERO) };
        let targets: Vec<Ipv4Addr> = (1..=4).map(ip).collect();
        let found = run(&fake, &targets, &[0, 1], &answers, &settings);
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), vec![ip(2), ip(3), ip(4)]);
        let sent = fake.sent.borrow();
        let sends_to = |target: Ipv4Addr| sent.iter().filter(|sent| sent.0 == target).count();
        assert_eq!(sends_to(ip(1)), 6); // two probes in each of three rounds
        assert!(sends_to(ip(2)) <= 2); // answered in the first round
        assert!(sends_to(ip(3)) <= 4);
    }

    /// Answers every probe, after a round trip of `delay`.
    struct Slow {
        answers: Sender<Heard>,
        delay: Duration,
        sent: RefCell<usize>,
    }

    impl ProbeSender for Slow {
        type Probe = usize;

        fn send(&self, target: Ipv4Addr, _probe: usize) {
            *self.sent.borrow_mut() += 1;
            let answers = self.answers.clone();
            let delay = self.delay;
            thread::spawn(move || {
                thread::sleep(delay);
                let _ = answers.send(heard(target, Instant::now()));
            });
        }
    }

    #[test]
    fn a_target_that_answers_within_the_spacing_gets_one_probe() {
        let (sender, answers) = mpsc::channel();
        let slow = Slow { answers: sender, delay: ms(10), sent: RefCell::new(0) };
        let settings = Settings { rate: 1000, rounds: 1, wait: Timing::Fixed(ms(50)), spacing: Timing::Measured };
        let found = run(&slow, &[ip(1)], &[0, 1, 2, 3, 4, 5, 6, 7, 8], &answers, &settings);
        assert_eq!(found.len(), 1);
        assert_eq!(*slow.sent.borrow(), 1);
    }

    #[test]
    fn a_first_answer_measures_the_round_trip_from_the_last_probe_to_its_target() {
        let (_sender, answers) = mpsc::channel();
        let mut listener = Listener::new(&answers, &[ip(1), ip(2)]);
        let mut round = Round::new(Vec::new());
        let start = Instant::now();
        round.sent(ip(1), start);
        round.sent(ip(1), start + ms(500));
        assert_eq!(listener.timeout(), FIRST_TIMEOUT);
        listener.note(heard(ip(1), start + ms(510)), &round);
        listener.note(heard(ip(1), start + ms(900)), &round); // a second answer: not measured
        listener.note(heard(ip(3), start + ms(900)), &round); // not a target: not measured
        assert_eq!(listener.round_trip.as_ref().map(RoundTrip::smoothed), Some(ms(10)));
        assert_eq!(listener.timeout(), ms(100)); // 10 + 4 × 5, raised to the minimum
    }

    #[test]
    fn a_probe_to_a_recently_probed_target_waits_while_others_go_first() {
        let start = Instant::now();
        let spacing = ms(250);
        let mut round = Round::new(vec![(ip(1), 0), (ip(1), 1), (ip(2), 0)]);
        let nothing = Found::new();
        assert_eq!(round.next(start, &nothing, spacing), Next::Send(ip(1), 0));
        round.sent(ip(1), start);
        assert_eq!(round.next(start, &nothing, spacing), Next::Send(ip(2), 0));
        round.sent(ip(2), start);
        assert_eq!(round.next(start, &nothing, spacing), Next::WaitUntil(start + spacing));
        assert_eq!(round.next(start + spacing, &nothing, spacing), Next::Send(ip(1), 1));
        round.sent(ip(1), start + spacing);
        assert_eq!(round.next(start + spacing, &nothing, spacing), Next::Done);
    }

    #[test]
    fn a_waiting_probe_is_dropped_once_its_target_answers() {
        let start = Instant::now();
        let spacing = ms(250);
        let mut round = Round::new(vec![(ip(1), 0), (ip(1), 1)]);
        assert_eq!(round.next(start, &Found::new(), spacing), Next::Send(ip(1), 0));
        round.sent(ip(1), start);
        assert_eq!(round.next(start, &Found::new(), spacing), Next::WaitUntil(start + spacing));
        let mut answered = Found::new();
        answered.insert(ip(1), Sighting { evidence: Evidence::Reply(Answer::EchoReply), round_trip: None });
        assert_eq!(round.next(start + spacing, &answered, spacing), Next::Done);
    }

    #[test]
    fn without_spacing_the_planned_order_is_kept() {
        let start = Instant::now();
        let order = vec![(ip(1), 0), (ip(1), 1), (ip(2), 0)];
        let mut round = Round::new(order.clone());
        for (target, probe) in order {
            assert_eq!(round.next(start, &Found::new(), Duration::ZERO), Next::Send(target, probe));
            round.sent(target, start);
        }
        assert_eq!(round.next(start, &Found::new(), Duration::ZERO), Next::Done);
    }

    #[test]
    fn answers_from_addresses_not_probed_are_ignored() {
        let wanted: BTreeSet<Ipv4Addr> = [ip(1)].into();
        let mut found = Found::new();
        let now = Instant::now();
        assert!(!record(heard(ip(9), now), None, &wanted, &mut found));
        assert!(record(heard(ip(1), now), Some(ms(10)), &wanted, &mut found));
        let later = Heard { address: ip(1), evidence: Evidence::Reply(Answer::TimestampReply), at: now };
        assert!(!record(later, None, &wanted, &mut found));
        let first = Sighting { evidence: Evidence::Reply(Answer::EchoReply), round_trip: Some(ms(10)) };
        assert_eq!(found.into_iter().collect::<Vec<_>>(), vec![(ip(1), first)]);
    }

    #[test]
    fn a_round_covers_every_probe_of_every_silent_target() {
        let mut found = Found::new();
        found.insert(ip(2), Sighting { evidence: Evidence::Reply(Answer::EchoReply), round_trip: None });
        let mut order = plan_round(&[ip(1), ip(2), ip(3)], 2, &found, &mut Random::new(7));
        order.sort();
        assert_eq!(order, vec![(ip(1), 0), (ip(1), 1), (ip(3), 0), (ip(3), 1)]);
    }
}
