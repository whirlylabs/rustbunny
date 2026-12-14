//! Which hosts the scan gets, from what discovery found. Every live host is scanned, with
//! the trigger its first answer showed if that answer can end a batch. Silent addresses
//! behind routers and tunnels may be there and filter everything discovery sent; they
//! are scanned only when asked for, and can only borrow triggers. A silent address on one
//! of our segments didn't answer ARP, so it isn't there.

use crate::discover::{Evidence, Found, Plan, Sighting};
use crate::probe::quality;
use crate::scan::host::FoundTrigger;
use crate::scan::scheduler::Target;
use std::net::Ipv4Addr;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub targets: Vec<Target>,
    /// Silent addresses behind routers and tunnels, not scanned.
    pub silent: Vec<Ipv4Addr>,
    /// Addresses on our segments that didn't answer ARP.
    pub absent: Vec<Ipv4Addr>,
}

/// `arp_found`: what the ARP sweeps found; `ip_found`: what the IP sweep found, among
/// them the answers of the hosts ARP found. `scan_silent`: also scan the silent addresses
/// behind routers and tunnels.
pub fn select(plan: &Plan, arp_found: &Found, ip_found: &Found, scan_silent: bool) -> Selection {
    let mut selection = Selection::default();
    for segment in &plan.segments {
        for target in segment.ip_targets() {
            if arp_found.contains_key(&target.address) {
                let found = ip_found.get(&target.address).and_then(trigger);
                selection.targets.push(Target { address: target.address, path: target.path, found });
            } else {
                selection.absent.push(target.address);
            }
        }
    }
    for target in plan.ip_targets.iter().chain(&plan.own) {
        match ip_found.get(&target.address) {
            Some(sighting) => {
                let found = trigger(sighting);
                selection.targets.push(Target { address: target.address, path: target.path, found });
            }
            None if scan_silent => selection.targets.push(Target { address: target.address, path: target.path, found: None }),
            None => selection.silent.push(target.address),
        }
    }
    selection.targets.sort_by_key(|target| target.address);
    selection
}

/// The probe that a host answered, as its first trigger. A "port unreachable" answers the
/// UDP probe, which carries no batch ID, so it can't end a batch.
fn trigger(sighting: &Sighting) -> Option<FoundTrigger> {
    match sighting.evidence {
        Evidence::Reply(answer) => Some(FoundTrigger {
            trigger: answer.probe(),
            quality: quality(answer),
            round_trip: sighting.round_trip,
        }),
        Evidence::Arp { .. } | Evidence::Unreachable { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::{IpTarget, Segment};
    use crate::packet::Mac;
    use crate::probe::{Answer, Probe};
    use crate::system::route::PathKey;
    use std::time::Duration;

    const MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x17]);
    const SEGMENT: PathKey = PathKey { interface: 2, gateway: None };
    const VPN: PathKey = PathKey { interface: 7, gateway: Some(Ipv4Addr::new(192, 0, 2, 1)) };

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn seen(evidence: Evidence) -> Sighting {
        Sighting { evidence, round_trip: Some(Duration::from_millis(7)) }
    }

    /// Two addresses on a segment, two behind the VPN.
    fn plan() -> Plan {
        let segment = Segment {
            interface: String::from("eth0"),
            index: 2,
            mac: MAC,
            address: ip("203.0.113.17"),
            targets: vec![ip("203.0.113.1"), ip("203.0.113.2")],
        };
        let routed = |address: &str| IpTarget { address: ip(address), source: ip("192.0.2.201"), path: VPN };
        Plan { segments: vec![segment], ip_targets: vec![routed("198.51.100.1"), routed("198.51.100.2")], ..Plan::default() }
    }

    fn found(entries: &[(&str, Evidence)]) -> Found {
        let mut found = Found::new();
        for (address, evidence) in entries {
            found.insert(ip(address), seen(*evidence));
        }
        found
    }

    #[test]
    fn live_hosts_are_scanned_with_the_probe_they_answered() {
        let arp = found(&[("203.0.113.1", Evidence::Arp { mac: MAC })]);
        let ip_found = found(&[
            ("203.0.113.1", Evidence::Reply(Answer::Reset { port: 23 })),
            ("198.51.100.1", Evidence::Reply(Answer::EchoReply)),
        ]);
        let selection = select(&plan(), &arp, &ip_found, false);
        let first = |probe, quality| Some(FoundTrigger { trigger: probe, quality, round_trip: Some(Duration::from_millis(7)) });
        assert_eq!(
            selection.targets,
            vec![
                Target { address: ip("198.51.100.1"), path: VPN, found: first(Probe::Echo, 2) },
                Target { address: ip("203.0.113.1"), path: SEGMENT, found: first(Probe::Syn(23), 0) },
            ]
        );
        assert_eq!(selection.silent, vec![ip("198.51.100.2")]);
        assert_eq!(selection.absent, vec![ip("203.0.113.2")]);
    }

    #[test]
    fn hosts_that_answered_only_arp_or_udp_are_scanned_without_a_trigger() {
        let arp = found(&[("203.0.113.1", Evidence::Arp { mac: MAC })]);
        let ip_found = found(&[("198.51.100.1", Evidence::Unreachable { code: 3 })]);
        let selection = select(&plan(), &arp, &ip_found, false);
        let without = |address: &str, path| Target { address: ip(address), path, found: None };
        assert_eq!(selection.targets, vec![without("198.51.100.1", VPN), without("203.0.113.1", SEGMENT)]);
    }

    #[test]
    fn silent_routed_addresses_are_scanned_when_asked_but_absent_ones_never() {
        let selection = select(&plan(), &Found::new(), &Found::new(), true);
        let addresses: Vec<Ipv4Addr> = selection.targets.iter().map(|target| target.address).collect();
        assert_eq!(addresses, vec![ip("198.51.100.1"), ip("198.51.100.2")]);
        assert_eq!(selection.absent, vec![ip("203.0.113.1"), ip("203.0.113.2")]);
    }
}
