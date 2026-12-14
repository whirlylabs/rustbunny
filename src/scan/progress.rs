//! The ports of one host: which still wait to be sent, how often each was sent, and what
//! each answered. Which ports form a batch and how a batch ended is decided elsewhere;
//! this only takes the outcome.

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

/// Filtered ports are scanned again this often at the end, unless more than
/// `MAX_FILTERED_PERCENT` of all ports are filtered: then a firewall drops them, and
/// asking again only costs time.
const RESCANS: u32 = 2;
const MAX_FILTERED_PERCENT: usize = 30;

pub struct Progress {
    waiting: VecDeque<u16>,
    tries: BTreeMap<u16, u32>,
    results: BTreeMap<u16, PortState>,
    /// How often a port is sent before it counts as filtered when its batches keep
    /// getting lost.
    max_tries: u32,
    rescans_left: u32,
}

impl Progress {
    pub fn new(ports: Vec<u16>, max_tries: u32) -> Progress {
        Progress {
            waiting: ports.into(),
            tries: BTreeMap::new(),
            results: BTreeMap::new(),
            max_tries,
            rescans_left: RESCANS,
        }
    }

    pub fn has_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Up to `count` waiting ports, in order, for the next batch; each counts one more try.
    pub fn take(&mut self, count: usize) -> Vec<u16> {
        let count = count.min(self.waiting.len());
        let ports: Vec<u16> = self.waiting.drain(..count).collect();
        for &port in &ports {
            *self.tries.entry(port).or_insert(0) += 1;
        }
        ports
    }

    pub fn was_sent(&self, port: u16) -> bool {
        self.tries.contains_key(&port)
    }

    /// A port answered. A late answer still counts, even after the port was taken for
    /// filtered.
    pub fn record(&mut self, port: u16, state: PortState) {
        self.results.insert(port, state);
    }

    /// The batch got through: its silent ports are filtered.
    pub fn delivered(&mut self, ports: &[u16]) {
        for &port in ports {
            self.results.entry(port).or_insert(PortState::Filtered);
        }
    }

    /// The batch was lost, or its answers may have been: its silent ports go out again
    /// first, in their order, unless their tries are used up; then they are filtered.
    pub fn lost(&mut self, ports: &[u16]) {
        for &port in ports.iter().rev() {
            if self.results.contains_key(&port) {
                continue;
            }
            if self.tries[&port] >= self.max_tries {
                self.results.insert(port, PortState::Filtered);
            } else {
                self.waiting.push_front(port);
            }
        }
    }

    /// A batch taken for lost got through after all: its silent ports are filtered, and
    /// those not sent again yet stay out of the queue.
    pub fn taken_back(&mut self, ports: &[u16]) {
        for &port in ports {
            if self.results.contains_key(&port) {
                continue;
            }
            self.results.insert(port, PortState::Filtered);
            self.waiting.retain(|waiting| *waiting != port);
        }
    }

    /// Once nothing waits and no batch is out: the filtered ports wait once more, unless
    /// the rescans are used up or too many ports are filtered.
    pub fn rescan_filtered(&mut self) {
        let filtered: Vec<u16> = self
            .results
            .iter()
            .filter(|(_, state)| **state == PortState::Filtered)
            .map(|(port, _)| *port)
            .collect();
        if self.rescans_left == 0 || filtered.is_empty() {
            return;
        }
        if filtered.len() * 100 / self.results.len() > MAX_FILTERED_PERCENT {
            return;
        }
        self.rescans_left -= 1;
        for port in filtered {
            self.results.remove(&port);
            self.tries.insert(port, 0);
            self.waiting.push_back(port);
        }
    }

    pub fn results(&self) -> &BTreeMap<u16, PortState> {
        &self.results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PortState::*;

    fn results(progress: &Progress) -> Vec<(u16, PortState)> {
        progress.results().iter().map(|(port, state)| (*port, *state)).collect()
    }

    #[test]
    fn ports_are_taken_in_order_and_count_as_sent() {
        let mut progress = Progress::new(vec![5, 1, 9], 3);
        assert_eq!(progress.take(2), vec![5, 1]);
        assert!(progress.was_sent(5));
        assert!(!progress.was_sent(9));
        assert_eq!(progress.take(10), vec![9]);
        assert!(!progress.has_waiting());
    }

    #[test]
    fn silent_ports_of_a_lost_batch_go_first_until_their_tries_are_used_up() {
        let mut progress = Progress::new(vec![1, 2, 3, 4], 2);
        let batch = progress.take(3);
        progress.record(2, Open);
        progress.lost(&batch);
        assert_eq!(progress.take(10), vec![1, 3, 4]);
        progress.lost(&[1, 3]);
        assert_eq!(results(&progress), vec![(1, Filtered), (2, Open), (3, Filtered)]);
    }

    #[test]
    fn a_batch_taken_back_keeps_its_ports_out_of_the_queue() {
        let mut progress = Progress::new(vec![1, 2, 3], 3);
        let batch = progress.take(2);
        progress.lost(&batch);
        progress.taken_back(&batch);
        assert_eq!(progress.take(10), vec![3]);
        assert_eq!(results(&progress), vec![(1, Filtered), (2, Filtered)]);
    }
}
