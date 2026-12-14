//! Random numbers for this run: identifiers that tell our packets from others, and the
//! order in which targets are probed. Not for secrets.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// Random bits from the standard library's randomly keyed hasher.
pub fn seed() -> u64 {
    RandomState::new().hash_one(0u64)
}

/// xorshift64*: fast, and even enough to spread probes over targets.
pub struct Random {
    state: u64,
}

impl Random {
    pub fn new(seed: u64) -> Random {
        // The state must never be zero.
        Random { state: seed | 1 }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut state = self.state;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.state = state;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `bound`, which must not be zero. The modulo's bias is far too small
    /// to matter for an order of probes.
    pub fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    /// Fisher-Yates: every order equally likely.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let other = self.below(last + 1);
            items.swap(last, other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shuffle_keeps_every_item_and_changes_the_order() {
        let mut random = Random::new(42);
        let mut items: Vec<u32> = (0..1000).collect();
        random.shuffle(&mut items);
        assert_ne!(items, (0..1000).collect::<Vec<u32>>());
        items.sort();
        assert_eq!(items, (0..1000).collect::<Vec<u32>>());
    }

    #[test]
    fn a_zero_seed_still_gives_random_numbers() {
        let mut random = Random::new(0);
        assert_ne!(random.next_u64(), random.next_u64());
    }
}
