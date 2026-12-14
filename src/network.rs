//! IPv4 networks such as 198.51.100.0/24.

use std::fmt;
use std::net::Ipv4Addr;

/// An IPv4 network: its first address and prefix length. A /32 is a single host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network {
    first: Ipv4Addr,
    prefix: u8,
}

impl Network {
    /// The network of this prefix length that contains `address`.
    pub fn new(address: Ipv4Addr, prefix: u8) -> Network {
        let prefix = prefix.min(32);
        Network { first: Ipv4Addr::from(u32::from(address) & mask(prefix)), prefix }
    }

    pub fn host(address: Ipv4Addr) -> Network {
        Network::new(address, 32)
    }

    pub fn first(&self) -> Ipv4Addr {
        self.first
    }

    pub fn last(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.first) | !mask(self.prefix))
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.prefix) == u32::from(self.first)
    }

    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        (u32::from(self.first)..=u32::from(self.last())).map(Ipv4Addr::from)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == 32 {
            write!(formatter, "{}", self.first)
        } else {
            write!(formatter, "{}/{}", self.first, self.prefix)
        }
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_network_contains_everything() {
        let everything = Network::new(Ipv4Addr::new(1, 2, 3, 4), 0);
        assert_eq!(everything.first(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(everything.last(), Ipv4Addr::BROADCAST);
        assert!(everything.contains(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
