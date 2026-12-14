//! Triggers: packets the target is known to answer. Their quality classes follow
//! PortBunny's (lower is better): an answer by RST is best, then SYN-ACK, then ICMP.
//! Every port that answers during the scan becomes another trigger; batches take the
//! best class's triggers in turn, so no single trigger carries the whole scan.

use crate::probe::{Probe, Quality};

/// A probe the target is known to answer.
pub type Trigger = Probe;

const MAX_TRIGGERS: usize = 40;

/// Losses in a row, each while the path was fine, after which a trigger counts as dead:
/// the host stopped answering it, for example because it limits SYNs to that port.
const LOSSES_UNTIL_DEAD: u32 = 3;

struct Entry<T> {
    trigger: T,
    quality: Quality,
    losses_in_a_row: u32,
    /// The number of the latest batch whose trigger this was and came back.
    last_answered: Option<u64>,
}

/// The triggers found so far; only those of the best quality are used. A host's set
/// holds its probes, a path's set the probes of all its hosts with their addresses.
pub struct TriggerSet<T> {
    entries: Vec<Entry<T>>,
    next: usize,
}

impl<T: Copy + PartialEq> TriggerSet<T> {
    pub fn new() -> TriggerSet<T> {
        TriggerSet { entries: Vec::new(), next: 0 }
    }

    /// Takes a trigger unless it is known, worse than the best, or the set is full.
    pub fn add(&mut self, trigger: T, quality: Quality) {
        let known = self.entries.iter().any(|entry| entry.trigger == trigger);
        if known || quality > self.best() || self.entries.len() >= MAX_TRIGGERS {
            return;
        }
        self.entries.push(Entry { trigger, quality, losses_in_a_row: 0, last_answered: None });
    }

    /// The next trigger of the best quality, in turn; None while the set is empty.
    pub fn next(&mut self) -> Option<T> {
        let best = self.best();
        for offset in 0..self.entries.len() {
            let index = (self.next + offset) % self.entries.len();
            if self.entries[index].quality == best {
                self.next = index + 1;
                return Some(self.entries[index].trigger);
            }
        }
        None
    }

    /// The trigger of batch `batch` was answered: its losses so far were chance.
    pub fn answered(&mut self, trigger: T, batch: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.trigger == trigger) {
            entry.losses_in_a_row = 0;
            let latest = entry.last_answered.map_or(batch, |last| last.max(batch));
            entry.last_answered = Some(latest);
        }
    }

    /// The trigger of batch `batch` was lost while the path was fine. Batches are numbered
    /// in sending order; a loss counts towards the trigger's death only if no batch sent
    /// later had the trigger answered, since then the trigger still works. Returns
    /// whether it is now dead; a dead trigger leaves the set.
    pub fn lost(&mut self, trigger: T, batch: u64) -> bool {
        let Some(index) = self.entries.iter().position(|entry| entry.trigger == trigger) else {
            return false;
        };
        let answered_later = self.entries[index].last_answered.is_some_and(|last| last > batch);
        if answered_later {
            return false;
        }
        self.entries[index].losses_in_a_row += 1;
        if self.entries[index].losses_in_a_row < LOSSES_UNTIL_DEAD {
            return false;
        }
        self.remove(trigger);
        true
    }

    pub fn remove(&mut self, trigger: T) {
        self.entries.retain(|entry| entry.trigger != trigger);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many triggers of the best quality are in use.
    pub fn in_use(&self) -> usize {
        let best = self.best();
        self.entries.iter().filter(|entry| entry.quality == best).count()
    }

    fn best(&self) -> Quality {
        self.entries.iter().map(|entry| entry.quality).min().unwrap_or(Quality::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{quality, Answer};

    fn set(first: Trigger, quality: Quality) -> TriggerSet<Trigger> {
        let mut triggers = TriggerSet::new();
        triggers.add(first, quality);
        triggers
    }

    #[test]
    fn triggers_of_the_best_quality_take_turns() {
        let mut triggers = set(Trigger::Syn(80), quality(Answer::Reset { port: 80 }));
        triggers.add(Trigger::Syn(81), quality(Answer::Reset { port: 81 }));
        assert_eq!(
            [triggers.next(), triggers.next(), triggers.next()],
            [Some(Trigger::Syn(80)), Some(Trigger::Syn(81)), Some(Trigger::Syn(80))]
        );
    }

    #[test]
    fn a_better_trigger_replaces_the_worse_ones_and_worse_ones_are_not_taken() {
        let mut triggers = set(Trigger::Echo, quality(Answer::EchoReply));
        triggers.add(Trigger::Syn(22), quality(Answer::SynAck { port: 22 }));
        assert_eq!([triggers.next(), triggers.next()], [Some(Trigger::Syn(22)), Some(Trigger::Syn(22))]);
        triggers.add(Trigger::Syn(23), quality(Answer::EchoReply));
        assert_eq!(triggers.in_use(), 1);
    }

    #[test]
    fn known_triggers_are_not_added_twice_and_the_set_is_limited() {
        let mut triggers = set(Trigger::Syn(1), 0);
        triggers.add(Trigger::Syn(1), 0);
        assert_eq!(triggers.in_use(), 1);
        for port in 2..100 {
            triggers.add(Trigger::Syn(port), 0);
        }
        assert_eq!(triggers.in_use(), MAX_TRIGGERS);
    }

    #[test]
    fn an_empty_set_has_no_next_trigger() {
        let mut triggers: TriggerSet<Trigger> = TriggerSet::new();
        assert!(triggers.is_empty());
        assert_eq!(triggers.next(), None);
    }

    #[test]
    fn a_trigger_dies_after_three_losses_in_a_row() {
        let mut triggers = set(Trigger::Syn(22), 1);
        assert!(!triggers.lost(Trigger::Syn(22), 0));
        assert!(!triggers.lost(Trigger::Syn(22), 1));
        triggers.answered(Trigger::Syn(22), 2);
        assert!(!triggers.lost(Trigger::Syn(22), 3));
        assert!(!triggers.lost(Trigger::Syn(22), 4));
        assert!(triggers.lost(Trigger::Syn(22), 5));
        assert!(triggers.is_empty());
        assert!(!triggers.lost(Trigger::Syn(22), 6));
    }

    #[test]
    fn losses_of_batches_sent_before_the_triggers_latest_answer_do_not_count() {
        let mut triggers = set(Trigger::Syn(22), 1);
        triggers.answered(Trigger::Syn(22), 3);
        for batch in 0..3 {
            assert!(!triggers.lost(Trigger::Syn(22), batch));
        }
        assert!(!triggers.lost(Trigger::Syn(22), 4));
        assert!(!triggers.lost(Trigger::Syn(22), 5));
        assert!(triggers.lost(Trigger::Syn(22), 6));
    }

    #[test]
    fn once_the_best_triggers_are_dead_the_worse_ones_known_before_take_over() {
        let mut triggers = set(Trigger::Echo, quality(Answer::EchoReply));
        triggers.add(Trigger::Syn(22), quality(Answer::SynAck { port: 22 }));
        triggers.remove(Trigger::Syn(22));
        assert_eq!(triggers.next(), Some(Trigger::Echo));
    }

    #[test]
    fn a_paths_set_keeps_the_host_with_each_probe() {
        let first = std::net::Ipv4Addr::new(10, 0, 0, 1);
        let second = std::net::Ipv4Addr::new(10, 0, 0, 2);
        let mut triggers = TriggerSet::new();
        triggers.add((first, Trigger::Syn(22)), 1);
        triggers.add((second, Trigger::Syn(22)), 1);
        assert_eq!(triggers.next(), Some((first, Trigger::Syn(22))));
        assert_eq!(triggers.next(), Some((second, Trigger::Syn(22))));
    }
}
