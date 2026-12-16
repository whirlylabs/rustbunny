//! The port scan of many hosts as a state machine, without I/O. Up to `active_hosts`
//! hosts are scanned at a time, and a finished host's place goes to the next one at
//! once. The hosts behind one path share its window and take turns, each sending at most
//! one batch per turn. Every batch ends with the closest trigger there is: one of the
//! host's own, or else one that a related host on the same path answers. A lost trigger
//! is blamed on its host or on the path (see `path`); one lost too often while the path
//! is fine dies, and its host borrows from then on. A batch that got through is closed
//! only once the batches close to it on its path are no longer awaiting their trigger;
//! if one of them was lost, its silent ports go out again.

use crate::scan::host::{FoundTrigger, Host};
use crate::scan::path::{HostTrigger, Loss, Path};
use crate::scan::progress::PortState;
use crate::scan::triggers::Trigger;
use crate::round_trip::FIRST_TIMEOUT;
use crate::system::route::PathKey;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub struct Settings {
    pub batch_size: usize,
    /// How often a port is sent before it counts as filtered when its batches keep
    /// getting lost.
    pub max_tries: u32,
    /// How many hosts are scanned at a time.
    pub active_hosts: usize,
}

/// Ports per batch, as in PortBunny.
const BATCH_SIZE: usize = 10;

/// Lost batches are what congestion control reacts to; a port whose batches were lost
/// three times is taken for filtered.
const MAX_TRIES: u32 = 3;

/// Enough hosts to fill the windows of their paths: throughput is set by each path's
/// window and each host's cap, not by this number.
const ACTIVE_HOSTS: usize = 32;

impl Default for Settings {
    fn default() -> Settings {
        Settings { batch_size: BATCH_SIZE, max_tries: MAX_TRIES, active_hosts: ACTIVE_HOSTS }
    }
}

/// A host to scan, the path to it, and the trigger discovery found for it, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub address: Ipv4Addr,
    pub path: PathKey,
    pub found: Option<FoundTrigger>,
}

/// A packet the scan wants sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outgoing {
    Port(u16),
    /// The trigger ending the batch with this ID.
    Trigger { batch: u16, trigger: Trigger },
}

/// A packet and the host it goes to. A borrowed trigger goes to another host than the
/// ports before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub to: Ipv4Addr,
    pub outgoing: Outgoing,
}

pub enum Event {
    /// The first SYN-ACK from a port: it is open.
    Open { host: Ipv4Addr, port: u16 },
    Finished { host: Host },
    /// Neither the host nor any other host on its path has a trigger, so nothing could
    /// tell its silent ports from lost probes.
    NotScanned { host: Ipv4Addr },
}

/// Ports of an answered batch may still answer for about a round trip; at least this long.
const MIN_GRACE: Duration = Duration::from_millis(5);

/// Lost batches kept so that a late answer to their trigger can still be recognised.
const RECENT_LOST_BATCHES: usize = 1000;

struct Batch {
    host: Ipv4Addr,
    path: PathKey,
    /// Its number on the path, in sending order.
    number: u64,
    ports: Vec<u16>,
    trigger: HostTrigger,
    /// The trigger is one of the host's own, not borrowed.
    own: bool,
    sent: Instant,
    answered: Option<Instant>,
}

impl Batch {
    /// A lost batch lowers its host's cap only if the host's own trigger was lost while
    /// the path was fine.
    fn blames_its_host(&self, loss: Loss) -> bool {
        self.own && matches!(loss, Loss::Host { .. })
    }
}

struct LostBatch {
    id: u16,
    batch: Batch,
    loss: Loss,
}

struct Active {
    host: Host,
    path: PathKey,
    /// Its batches not closed yet.
    batches: usize,
}

pub struct Scheduler {
    settings: Settings,
    ports: Vec<u16>,
    queue: VecDeque<Target>,
    active: BTreeMap<Ipv4Addr, Active>,
    /// The active hosts in the order they take turns.
    turns: Vec<Ipv4Addr>,
    /// The host whose turn comes next: the one after the last host that sent.
    next_turn: usize,
    paths: BTreeMap<PathKey, Path>,
    batches: BTreeMap<u16, Batch>,
    lost: VecDeque<LostBatch>,
    next_batch: u16,
    dead_triggers: BTreeSet<HostTrigger>,
    events: Vec<Event>,
}

impl Scheduler {
    /// The triggers discovery found are lent to the hosts of their path from the start.
    pub fn new(targets: Vec<Target>, ports: Vec<u16>, settings: Settings) -> Scheduler {
        let mut paths: BTreeMap<PathKey, Path> = BTreeMap::new();
        for target in &targets {
            let path = paths.entry(target.path).or_insert_with(Path::new);
            if let Some(found) = target.found {
                path.add_trigger(target.address, found.trigger, found.quality);
            }
        }
        Scheduler {
            settings,
            ports,
            queue: targets.into(),
            active: BTreeMap::new(),
            turns: Vec::new(),
            next_turn: 0,
            paths,
            batches: BTreeMap::new(),
            lost: VecDeque::new(),
            next_batch: 0,
            dead_triggers: BTreeSet::new(),
            events: Vec::new(),
        }
    }

    /// The packets to send now, at most `budget`. Free places go to the next hosts first;
    /// then the active hosts take turns, one batch each, until no host may send more or
    /// the next batch would exceed the budget.
    pub fn send(&mut self, now: Instant, budget: usize) -> Vec<Packet> {
        self.fill_places();
        let mut packets = Vec::new();
        loop {
            let mut any_sent = false;
            let count = self.turns.len();
            let start = self.next_turn;
            for offset in 0..count {
                if packets.len() + self.batch_packets() > budget {
                    return packets;
                }
                let index = (start + offset) % count;
                if self.send_batch(self.turns[index], now, &mut packets) {
                    any_sent = true;
                    self.next_turn = (index + 1) % count;
                }
            }
            if !any_sent {
                return packets;
            }
        }
    }

    /// The most packets one batch takes: its ports and its trigger.
    pub fn batch_packets(&self) -> usize {
        self.settings.batch_size + 1
    }

    /// A port of `host` answered: open (SYN-ACK) or closed (RST). It becomes a trigger of
    /// the host and of its path. Its first SYN-ACK is reported as an open port.
    pub fn port_answered(&mut self, host: Ipv4Addr, port: u16, open: bool) {
        let Some(active) = self.active.get_mut(&host) else {
            return;
        };
        let was_open = active.host.is_open(port);
        let state = if open { PortState::Open } else { PortState::Closed };
        let Some((trigger, quality)) = active.host.port_answered(port, state) else {
            return;
        };
        if open && !was_open {
            self.events.push(Event::Open { host, port });
        }
        if self.dead_triggers.contains(&(host, trigger)) {
            return;
        }
        if let Some(path) = self.paths.get_mut(&active.path) {
            path.add_trigger(host, trigger, quality);
        }
    }

    /// `from` answered the trigger of batch `id` at `at`: the batch got through. If it had
    /// been taken for lost, the loss was only a late answer.
    pub fn trigger_answered(&mut self, id: u16, from: Ipv4Addr, at: Instant) {
        if let Some(batch) = self.batches.get_mut(&id) {
            if batch.trigger.0 != from || batch.answered.is_some() {
                return;
            }
            batch.answered = Some(at);
            let round_trip = at.saturating_duration_since(batch.sent);
            if let Some(path) = self.paths.get_mut(&batch.path) {
                path.trigger_answered(batch.number, batch.trigger, round_trip);
            }
            if let Some(active) = self.active.get_mut(&batch.host) {
                active.host.trigger_answered(batch.own, round_trip);
            }
            return;
        }
        let Some(index) = self.lost.iter().position(|lost| lost.id == id && lost.batch.trigger.0 == from) else {
            return;
        };
        let Some(LostBatch { batch, loss, .. }) = self.lost.remove(index) else {
            return;
        };
        let round_trip = at.saturating_duration_since(batch.sent);
        if let Some(path) = self.paths.get_mut(&batch.path) {
            path.late_answer(batch.number, batch.trigger, loss, round_trip);
        }
        if let Some(active) = self.active.get_mut(&batch.host) {
            active.host.late_answer(&batch.ports, batch.blames_its_host(loss), round_trip);
        }
    }

    /// Closes the batches whose time is up, answered ones after a grace period for their
    /// ports' answers, unanswered ones after the timeout; then finishes the hosts that
    /// are done. Unanswered batches close first, so that the answered ones waiting for
    /// them can close in the same call.
    pub fn check(&mut self, now: Instant) {
        let mut ids: Vec<u16> = self.batches.keys().copied().collect();
        ids.sort_by_key(|id| self.batches[id].answered.is_some());
        for id in ids {
            if !self.is_due(&self.batches[&id], now) {
                continue;
            }
            if let Some(batch) = self.batches.remove(&id) {
                self.close(id, batch, now);
            }
        }
        self.finish_hosts();
    }

    /// When the next batch's time is up; None without batches out. A batch waiting for
    /// its neighbours has no time of its own: it closes after them.
    pub fn deadline(&self) -> Option<Instant> {
        self.batches
            .values()
            .filter(|batch| !self.waits_for_neighbours(batch))
            .map(|batch| self.deadline_of(batch))
            .min()
    }

    pub fn finished(&self) -> bool {
        self.queue.is_empty() && self.active.is_empty()
    }

    /// What happened since the last call, in order.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn fill_places(&mut self) {
        while self.active.len() < self.settings.active_hosts {
            let Some(target) = self.queue.pop_front() else {
                return;
            };
            self.activate(target);
        }
    }

    /// A host without a trigger of its own can only borrow; with nothing on its path to
    /// borrow, it is not scanned.
    fn activate(&mut self, target: Target) {
        let is_dead = |found: &FoundTrigger| self.dead_triggers.contains(&(target.address, found.trigger));
        let found = target.found.filter(|found| !is_dead(found));
        let path_has_triggers = self.paths.get(&target.path).is_some_and(Path::has_triggers);
        if found.is_none() && !path_has_triggers {
            self.events.push(Event::NotScanned { host: target.address });
            return;
        }
        let host = Host::new(target.address, self.ports.clone(), self.settings.max_tries, found);
        self.active.insert(target.address, Active { host, path: target.path, batches: 0 });
        self.turns.push(target.address);
    }

    /// One batch of `address`, if its cap, its path's window and a trigger allow it.
    fn send_batch(&mut self, address: Ipv4Addr, now: Instant, packets: &mut Vec<Packet>) -> bool {
        let Some(active) = self.active.get_mut(&address) else {
            return false;
        };
        let Some(path) = self.paths.get_mut(&active.path) else {
            return false;
        };
        if !active.host.can_send() || !path.has_room() {
            return false;
        }
        let (trigger, own) = match active.host.own_trigger() {
            Some(trigger) => ((address, trigger), true),
            None => match path.borrow_trigger() {
                Some(borrowed) => (borrowed, false),
                None => return false,
            },
        };
        let ports = active.host.take_batch(self.settings.batch_size);
        let number = path.batch_sent();
        active.batches += 1;
        let id = self.next_batch;
        self.next_batch = self.next_batch.wrapping_add(1);
        for &port in &ports {
            packets.push(Packet { to: address, outgoing: Outgoing::Port(port) });
        }
        packets.push(Packet { to: trigger.0, outgoing: Outgoing::Trigger { batch: id, trigger: trigger.1 } });
        let batch = Batch { host: address, path: active.path, number, ports, trigger, own, sent: now, answered: None };
        self.batches.insert(id, batch);
        true
    }

    fn close(&mut self, id: u16, batch: Batch, now: Instant) {
        let Some(path) = self.paths.get_mut(&batch.path) else {
            return;
        };
        let Some(active) = self.active.get_mut(&batch.host) else {
            path.closed(batch.number);
            return;
        };
        active.batches -= 1;
        if batch.answered.is_some() {
            if path.near_loss(batch.number) {
                active.host.delivered_near_loss(&batch.ports);
            } else {
                active.host.delivered(&batch.ports);
            }
            path.closed(batch.number);
            return;
        }
        let loss = path.trigger_lost(batch.number, batch.trigger, batch.sent, now);
        path.closed(batch.number);
        active.host.lost(&batch.ports, batch.blames_its_host(loss), batch.sent, now);
        if loss == (Loss::Host { trigger_died: true }) {
            self.trigger_died(batch.trigger);
        }
        self.lost.push_back(LostBatch { id, batch, loss });
        if self.lost.len() > RECENT_LOST_BATCHES {
            self.lost.pop_front();
        }
    }

    fn trigger_died(&mut self, trigger: HostTrigger) {
        self.dead_triggers.insert(trigger);
        if let Some(active) = self.active.get_mut(&trigger.0) {
            active.host.trigger_died(trigger.1);
        }
    }

    fn finish_hosts(&mut self) {
        let mut done = Vec::new();
        for address in self.turns.clone() {
            if self.settle(address) {
                done.push(address);
            }
        }
        for address in done {
            self.turns.retain(|turn| *turn != address);
            if let Some(active) = self.active.remove(&address) {
                self.events.push(Event::Finished { host: active.host });
            }
        }
        if self.next_turn >= self.turns.len() {
            self.next_turn = 0;
        }
    }

    /// Whether the host is done: no batch out and no port waiting, after its filtered
    /// ports had their chance to go out again; or ports waiting that no trigger is left
    /// to send with.
    fn settle(&mut self, address: Ipv4Addr) -> bool {
        let Some(active) = self.active.get_mut(&address) else {
            return false;
        };
        if active.batches > 0 {
            return false;
        }
        if !active.host.has_waiting() {
            active.host.rescan_filtered();
            return !active.host.has_waiting();
        }
        let path_has_triggers = self.paths.get(&active.path).is_some_and(Path::has_triggers);
        !active.host.has_own_trigger() && !path_has_triggers
    }

    fn is_due(&self, batch: &Batch, now: Instant) -> bool {
        now >= self.deadline_of(batch) && !self.waits_for_neighbours(batch)
    }

    /// An answered batch waits until the batches close to it on its path are answered or
    /// closed.
    fn waits_for_neighbours(&self, batch: &Batch) -> bool {
        let neighbour_unanswered =
            self.paths.get(&batch.path).is_some_and(|path| path.waits_for_neighbours(batch.number));
        batch.answered.is_some() && neighbour_unanswered
    }

    fn deadline_of(&self, batch: &Batch) -> Instant {
        match batch.answered {
            Some(at) => at + self.grace(batch),
            None => batch.sent + self.timeout(batch),
        }
    }

    /// The host's own round trip for its own triggers, the path's for borrowed ones.
    fn timeout(&self, batch: &Batch) -> Duration {
        let path_timeout = self.paths.get(&batch.path).map_or(FIRST_TIMEOUT, Path::timeout);
        if !batch.own {
            return path_timeout;
        }
        let host_timeout = self.active.get(&batch.host).and_then(|active| active.host.timeout());
        host_timeout.unwrap_or(path_timeout)
    }

    /// A port's answer travels like its host's triggers, so it comes within about a
    /// round trip of the host, or else of the path.
    fn grace(&self, batch: &Batch) -> Duration {
        let host = self.active.get(&batch.host).and_then(|active| active.host.smoothed());
        let path = self.paths.get(&batch.path).and_then(Path::smoothed);
        host.or(path).unwrap_or(MIN_GRACE).max(MIN_GRACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: PathKey = PathKey { interface: 2, gateway: Some(Ipv4Addr::new(192, 0, 2, 1)) };
    const OTHER_PATH: PathKey = PathKey { interface: 3, gateway: None };

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn found(port: u16) -> Option<FoundTrigger> {
        Some(FoundTrigger { trigger: Trigger::Syn(port), quality: 1, round_trip: Some(ms(10)) })
    }

    fn target(last: u8, found: Option<FoundTrigger>) -> Target {
        Target { address: ip(last), path: PATH, found }
    }

    fn scheduler(targets: Vec<Target>, ports: Vec<u16>, active_hosts: usize) -> Scheduler {
        Scheduler::new(targets, ports, Settings { batch_size: 2, max_tries: 5, active_hosts })
    }

    /// A batch as it went out: whose ports, and where its trigger went.
    #[derive(Debug, PartialEq, Eq)]
    struct Sent {
        host: Ipv4Addr,
        ports: Vec<u16>,
        id: u16,
        trigger: HostTrigger,
    }

    fn batches(packets: &[Packet]) -> Vec<Sent> {
        let mut batches = Vec::new();
        let mut ports = Vec::new();
        let mut host = None;
        for packet in packets {
            match packet.outgoing {
                Outgoing::Port(port) => {
                    host = Some(packet.to);
                    ports.push(port);
                }
                Outgoing::Trigger { batch, trigger } => {
                    let sent = Sent { host: host.unwrap(), ports: std::mem::take(&mut ports), id: batch, trigger: (packet.to, trigger) };
                    batches.push(sent);
                }
            }
        }
        batches
    }

    fn hosts(sent: &[Sent]) -> Vec<Ipv4Addr> {
        sent.iter().map(|batch| batch.host).collect()
    }

    fn finished(events: &[Event]) -> Vec<Ipv4Addr> {
        let mut hosts = Vec::new();
        for event in events {
            if let Event::Finished { host, .. } = event {
                hosts.push(host.address());
            }
        }
        hosts
    }

    fn opened(events: &[Event]) -> Vec<(Ipv4Addr, u16)> {
        let mut ports = Vec::new();
        for event in events {
            if let Event::Open { host, port } = event {
                ports.push((*host, *port));
            }
        }
        ports
    }

    #[test]
    fn an_open_port_is_reported_at_its_first_syn_ack_and_only_then() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22))], vec![1, 2], 1);
        scheduler.send(start, usize::MAX);
        scheduler.port_answered(ip(1), 1, true);
        assert_eq!(opened(&scheduler.take_events()), vec![(ip(1), 1)]);
        scheduler.port_answered(ip(1), 1, true); // the host sends its SYN-ACK again
        scheduler.port_answered(ip(1), 2, false);
        assert!(opened(&scheduler.take_events()).is_empty());
    }

    #[test]
    fn a_finished_host_makes_room_for_the_next_at_once() {
        let start = Instant::now();
        let targets = vec![target(1, found(22)), target(2, found(22)), target(3, found(22))];
        let mut scheduler = scheduler(targets, vec![1], 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        assert_eq!(hosts(&first), vec![ip(1)]); // the path's window starts at one batch
        scheduler.port_answered(ip(1), 1, false);
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10));
        let second = batches(&scheduler.send(start + ms(10), usize::MAX));
        assert_eq!(hosts(&second), vec![ip(2)]);
        scheduler.trigger_answered(second[0].id, ip(2), start + ms(15)); // nothing close was lost
        scheduler.check(start + ms(20)); // host 1's batch is done after a round trip of grace
        assert_eq!(finished(&scheduler.take_events()), vec![ip(1)]);
        assert_eq!(hosts(&batches(&scheduler.send(start + ms(20), usize::MAX))), vec![ip(3)]);
    }

    #[test]
    fn hosts_on_one_path_take_turns() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(22))], (1..=8).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10)); // window 2
        let second = batches(&scheduler.send(start + ms(10), usize::MAX));
        assert_eq!(hosts(&second), vec![ip(2), ip(1)]);
    }

    #[test]
    fn hosts_on_different_paths_have_windows_of_their_own() {
        let elsewhere = Target { address: ip(2), path: OTHER_PATH, found: found(22) };
        let mut scheduler = scheduler(vec![target(1, found(22)), elsewhere], (1..=8).collect(), 2);
        assert_eq!(hosts(&batches(&scheduler.send(Instant::now(), usize::MAX))), vec![ip(1), ip(2)]);
    }

    #[test]
    fn a_host_without_a_trigger_borrows_one_and_switches_to_its_own_once_a_port_answers() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(2, None), target(1, found(22))], (1..=8).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        assert_eq!(first, vec![Sent { host: ip(2), ports: vec![1, 2], id: 0, trigger: (ip(1), Trigger::Syn(22)) }]);
        scheduler.port_answered(ip(2), 1, false);
        scheduler.trigger_answered(0, ip(1), start + ms(10));
        let next = batches(&scheduler.send(start + ms(10), usize::MAX));
        let of_host_2: Vec<&Sent> = next.iter().filter(|batch| batch.host == ip(2)).collect();
        assert_eq!(of_host_2[0].trigger, (ip(2), Trigger::Syn(1)));
    }

    #[test]
    fn an_answer_from_another_host_does_not_close_a_batch() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22))], (1..=8).collect(), 1);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(9), start + ms(10));
        assert_eq!(scheduler.send(start + ms(10), usize::MAX), vec![]);
    }

    #[test]
    fn a_lost_trigger_is_blamed_on_its_host_when_a_later_one_came_back_and_else_on_the_path() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(80))], (1..=40).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10)); // window 2
        let now = start + ms(10);
        let round = batches(&scheduler.send(now, usize::MAX));
        assert_eq!(hosts(&round), vec![ip(2), ip(1)]);
        scheduler.trigger_answered(round[1].id, ip(1), now + ms(10)); // host 1's later batch came back
        scheduler.check(now + ms(1000)); // host 2's batch is lost
        assert_eq!(scheduler.paths[&PATH].window(), 3); // the path is fine
        let now = now + ms(1000);
        let resent = batches(&scheduler.send(now, usize::MAX));
        let of_host_2: Vec<&Sent> = resent.iter().filter(|batch| batch.host == ip(2)).collect();
        assert_eq!(of_host_2[0].ports, round[0].ports); // host 2's ports go out again
        scheduler.check(now + ms(5000)); // everything out is lost: the path is congested
        assert_eq!(scheduler.paths[&PATH].window(), 1);
    }

    #[test]
    fn a_batch_that_got_through_right_after_a_lost_one_sends_its_silent_ports_again() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(80))], (1..=40).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10)); // window 2
        let now = start + ms(10);
        let round = batches(&scheduler.send(now, usize::MAX));
        assert_eq!(hosts(&round), vec![ip(2), ip(1)]);
        scheduler.trigger_answered(round[1].id, ip(1), now + ms(10));
        scheduler.check(now + ms(50)); // past host 1's grace, but host 2's batch is still out
        assert!(scheduler.batches.contains_key(&round[1].id));
        scheduler.check(now + ms(1000)); // host 2's batch is lost, then host 1's closes
        let resent = batches(&scheduler.send(now + ms(1000), usize::MAX));
        let of_host_1: Vec<&Sent> = resent.iter().filter(|batch| batch.host == ip(1)).collect();
        assert_eq!(of_host_1[0].ports, round[1].ports);
    }

    #[test]
    fn a_batch_that_got_through_right_before_a_lost_one_does_not_count_its_silent_ports_filtered() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(80))], (1..=40).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10)); // window 2
        let now = start + ms(10);
        let round = batches(&scheduler.send(now, usize::MAX));
        assert_eq!(hosts(&round), vec![ip(2), ip(1)]);
        scheduler.port_answered(ip(2), round[0].ports[0], false);
        scheduler.trigger_answered(round[0].id, ip(2), now + ms(10));
        scheduler.check(now + ms(50)); // past host 2's grace, but host 1's later batch is still out
        assert!(scheduler.batches.contains_key(&round[0].id));
        scheduler.check(now + ms(1000)); // host 1's batch is lost, then host 2's closes
        let results = scheduler.active[&ip(2)].host.results();
        assert_eq!(results.get(&round[0].ports[0]), Some(&PortState::Closed)); // answered: stays
        assert_eq!(results.get(&round[0].ports[1]), None); // silent: waits to go out again
    }

    #[test]
    fn a_trigger_that_keeps_getting_lost_while_the_path_is_fine_dies_and_its_host_borrows() {
        let mut now = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(80))], (1..=40).collect(), 2);
        let first = batches(&scheduler.send(now, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), now + ms(10));
        for _ in 0..4 {
            now += ms(10);
            let mut round = batches(&scheduler.send(now, usize::MAX));
            // Host 2 answers, and a batch of host 2 after host 1's comes back too.
            for batch in &round {
                if batch.trigger.0 == ip(2) {
                    scheduler.trigger_answered(batch.id, ip(2), now + ms(5));
                }
            }
            round = batches(&scheduler.send(now + ms(5), usize::MAX));
            for batch in &round {
                if batch.trigger.0 == ip(2) {
                    scheduler.trigger_answered(batch.id, ip(2), now + ms(10));
                }
            }
            now += ms(2000);
            scheduler.check(now);
        }
        let later = batches(&scheduler.send(now, usize::MAX));
        let of_host_1: Vec<&Sent> = later.iter().filter(|batch| batch.host == ip(1)).collect();
        assert_eq!(of_host_1[0].trigger, (ip(2), Trigger::Syn(80)));
    }

    #[test]
    fn hosts_without_a_trigger_on_their_path_are_not_scanned() {
        let mut scheduler = scheduler(vec![target(1, None), target(2, None)], vec![1], 2);
        assert_eq!(scheduler.send(Instant::now(), usize::MAX), vec![]);
        let events = scheduler.take_events();
        assert!(matches!(events[..], [Event::NotScanned { host: first }, Event::NotScanned { host: second }] if first == ip(1) && second == ip(2)));
        assert!(scheduler.finished());
    }

    #[test]
    fn a_budget_holds_back_batches_that_would_exceed_it() {
        let start = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(22))], (1..=8).collect(), 2);
        let first = batches(&scheduler.send(start, usize::MAX));
        scheduler.trigger_answered(first[0].id, ip(1), start + ms(10)); // window 2
        assert_eq!(scheduler.send(start + ms(10), 5).len(), 3); // one batch of 2 ports and its trigger
        assert_eq!(scheduler.send(start + ms(10), 2), vec![]);
    }

    #[test]
    fn a_scan_of_two_hosts_runs_to_its_end() {
        let mut now = Instant::now();
        let mut scheduler = scheduler(vec![target(1, found(22)), target(2, found(22))], (1..=9).collect(), 1);
        let mut finished_hosts = Vec::new();
        while !scheduler.finished() {
            for batch in batches(&scheduler.send(now, usize::MAX)) {
                for port in batch.ports {
                    scheduler.port_answered(batch.host, port, port == 3);
                }
                scheduler.trigger_answered(batch.id, batch.trigger.0, now + ms(10));
            }
            now += ms(30);
            scheduler.check(now);
            finished_hosts.extend(finished(&scheduler.take_events()));
        }
        assert_eq!(finished_hosts, vec![ip(1), ip(2)]);
    }
}
