//! Targets given on the command line, such as "198.51.100.5" or "198.51.100.0/24".

use crate::network::Network;
use std::net::Ipv4Addr;

/// Networks larger than this are refused as targets: one route lookup per address.
pub const SHORTEST_PREFIX: u8 = 16;

/// A target given as "198.51.100.5" or "198.51.100.0/24".
pub fn parse(spec: &str) -> Result<Network, String> {
    let spec = spec.trim();
    let (address, prefix) = match spec.split_once('/') {
        Some((address, prefix)) => (address, prefix),
        None => (spec, "32"),
    };
    let address: Ipv4Addr = address.parse().map_err(|_| format!("'{spec}' is not an IPv4 address or network"))?;
    match prefix.parse::<u8>() {
        Ok(prefix) if (SHORTEST_PREFIX..=32).contains(&prefix) => Ok(Network::new(address, prefix)),
        _ => Err(format!("'{spec}': the prefix must be /{SHORTEST_PREFIX} to /32")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_address_is_a_host_network() {
        assert_eq!(parse("198.51.100.5"), Ok(Network::host(Ipv4Addr::new(198, 51, 100, 5))));
        assert_eq!(Network::host(Ipv4Addr::new(198, 51, 100, 5)).to_string(), "198.51.100.5");
    }

    #[test]
    fn a_network_covers_all_its_addresses_from_any_address_in_it() {
        let network = parse("203.0.113.17/30").unwrap();
        assert_eq!(network.to_string(), "203.0.113.16/30");
        let addresses: Vec<Ipv4Addr> = network.addresses().collect();
        assert_eq!(addresses, (16..=19).map(|last| Ipv4Addr::new(203, 0, 113, last)).collect::<Vec<_>>());
        assert_eq!(parse("172.16.0.0/16").unwrap().addresses().count(), 65536);
        assert!(network.contains(Ipv4Addr::new(203, 0, 113, 19)));
        assert!(!network.contains(Ipv4Addr::new(203, 0, 113, 20)));
    }

    #[test]
    fn bad_addresses_and_large_networks_are_refused() {
        assert!(parse("198.51.100").is_err());
        assert!(parse("10.0.0.0/8").is_err());
        assert!(parse("10.0.0.0/33").is_err());
    }
}
