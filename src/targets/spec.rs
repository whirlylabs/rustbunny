//! One target as given, such as "198.51.100.5", "198.51.100.0/24" or "www.example.com".

use crate::network::Network;
use std::net::Ipv4Addr;

/// Networks larger than this are refused as targets: one route lookup per address.
pub const SHORTEST_PREFIX: u8 = 16;

/// The longest host name DNS allows, and the longest label in it.
const MAX_NAME_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;

#[derive(Debug, PartialEq, Eq)]
pub enum Spec {
    /// An address, as a network of one, or a network in CIDR notation.
    Network(Network),
    /// A host name, to be resolved to its addresses.
    Name(String),
}

/// A target given as "198.51.100.5", "198.51.100.0/24" or "www.example.com". Text with a
/// "/", or of digits and dots only, is meant as an address or network and must be one.
pub fn parse(spec: &str) -> Result<Spec, String> {
    let spec = spec.trim();
    if spec.contains('/') || spec.chars().all(|character| character.is_ascii_digit() || character == '.') {
        return parse_network(spec).map(Spec::Network);
    }
    if is_host_name(spec) {
        return Ok(Spec::Name(spec.to_string()));
    }
    Err(format!("'{spec}' is not an IPv4 address, network or host name"))
}

/// Labels of letters, digits and hyphens, separated by dots. No label starts or ends with
/// a hyphen.
fn is_host_name(text: &str) -> bool {
    text.len() <= MAX_NAME_LENGTH && text.split('.').all(is_label)
}

fn is_label(label: &str) -> bool {
    let allowed = |character: char| character.is_ascii_alphanumeric() || character == '-';
    !label.is_empty()
        && label.len() <= MAX_LABEL_LENGTH
        && label.chars().all(allowed)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

fn parse_network(spec: &str) -> Result<Network, String> {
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

    fn parsed_network(spec: &str) -> Network {
        match parse(spec) {
            Ok(Spec::Network(network)) => network,
            other => panic!("'{spec}' is not a network: {other:?}"),
        }
    }

    #[test]
    fn a_single_address_is_a_host_network() {
        assert_eq!(parsed_network("198.51.100.5"), Network::host(Ipv4Addr::new(198, 51, 100, 5)));
        assert_eq!(Network::host(Ipv4Addr::new(198, 51, 100, 5)).to_string(), "198.51.100.5");
    }

    #[test]
    fn a_network_covers_all_its_addresses_from_any_address_in_it() {
        let network = parsed_network("203.0.113.17/30");
        assert_eq!(network.to_string(), "203.0.113.16/30");
        let addresses: Vec<Ipv4Addr> = network.addresses().collect();
        assert_eq!(addresses, (16..=19).map(|last| Ipv4Addr::new(203, 0, 113, last)).collect::<Vec<_>>());
        assert_eq!(parsed_network("172.16.0.0/16").addresses().count(), 65536);
        assert!(network.contains(Ipv4Addr::new(203, 0, 113, 19)));
        assert!(!network.contains(Ipv4Addr::new(203, 0, 113, 20)));
    }

    #[test]
    fn bad_addresses_and_large_networks_are_refused() {
        assert!(parse("198.51.100").is_err());
        assert!(parse("10.0.0.0/8").is_err());
        assert!(parse("10.0.0.0/33").is_err());
        assert!(parse("198.51.100.300").is_err());
    }

    #[test]
    fn anything_else_made_of_labels_is_a_host_name() {
        assert_eq!(parse("www.example.com"), Ok(Spec::Name("www.example.com".to_string())));
        assert_eq!(parse("localhost"), Ok(Spec::Name("localhost".to_string())));
        assert_eq!(parse("host-1.example.com"), Ok(Spec::Name("host-1.example.com".to_string())));
    }

    #[test]
    fn a_name_with_other_characters_or_empty_labels_is_refused() {
        assert!(parse("www.example.com:443").is_err());
        assert!(parse("https://example.com").is_err());
        assert!(parse("example..com").is_err());
        assert!(parse("-example.com").is_err());
        assert!(parse("under_score.example.com").is_err());
    }
}
