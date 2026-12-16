//! What to scan: targets given on the command line, in a file or on standard input.

pub mod list;
pub mod resolve;
pub mod spec;

use crate::network::Network;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// The addresses to scan and how each was given: as an address or in a network, by one or
/// more host names, or both. An address is scanned once however it was given. Its open
/// ports are reported once for each way it was given.
#[derive(Default)]
pub struct Targets {
    given_as_address: BTreeSet<Ipv4Addr>,
    names: BTreeMap<Ipv4Addr, BTreeSet<String>>,
}

impl Targets {
    pub fn add_network(&mut self, network: &Network) {
        self.given_as_address.extend(network.addresses());
    }

    pub fn add_name(&mut self, name: &str, addresses: &[Ipv4Addr]) {
        for address in addresses {
            self.names.entry(*address).or_default().insert(name.to_string());
        }
    }

    pub fn addresses(&self) -> BTreeSet<Ipv4Addr> {
        let mut addresses = self.given_as_address.clone();
        addresses.extend(self.names.keys());
        addresses
    }

    pub fn is_given_as_address(&self, address: Ipv4Addr) -> bool {
        self.given_as_address.contains(&address)
    }

    /// The host names that resolved to `address`, in order.
    pub fn names(&self, address: Ipv4Addr) -> Vec<&str> {
        match self.names.get(&address) {
            Some(names) => names.iter().map(String::as_str).collect(),
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    #[test]
    fn an_address_given_by_two_names_and_directly_is_scanned_once_and_known_three_ways() {
        let mut targets = Targets::default();
        targets.add_network(&Network::host(ip(7)));
        targets.add_name("www.example.com", &[ip(7)]);
        targets.add_name("example.com", &[ip(7), ip(8)]);
        assert_eq!(targets.addresses(), BTreeSet::from([ip(7), ip(8)]));
        assert!(targets.is_given_as_address(ip(7)));
        assert_eq!(targets.names(ip(7)), ["example.com", "www.example.com"]);
    }

    #[test]
    fn an_address_known_only_by_name_is_not_given_as_an_address() {
        let mut targets = Targets::default();
        targets.add_name("example.com", &[ip(8)]);
        assert!(!targets.is_given_as_address(ip(8)));
        assert_eq!(targets.names(ip(8)), ["example.com"]);
        assert!(targets.names(ip(9)).is_empty());
    }
}
