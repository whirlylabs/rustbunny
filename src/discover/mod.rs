//! Host discovery: which addresses of the given networks are alive. Addresses on one of
//! our Layer 2 segments get ARP requests on that segment, all others IP probes. Probes go
//! out in rounds, in random order and at a fixed rate; addresses that stay silent get
//! another round, up to the number of rounds set.

pub mod arp;
pub mod ip;
pub mod report;
pub mod rounds;

use crate::packet::Mac;
use crate::probe::Answer;
use crate::system::kernel::{Link, Route};
use crate::system::route::{PathKey, Reach, Router};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

/// The default rate and retries of a sweep.
pub const RATE: u32 = 5000;
pub const RETRIES: u32 = 2;

/// What showed that a host is alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Arp { mac: Mac },
    /// An answer to one of the IP probes.
    Reply(Answer),
    /// An ICMP "destination unreachable" from the target itself about one of our probes,
    /// usually "port unreachable" for the UDP probe.
    Unreachable { code: u8 },
}

impl fmt::Display for Evidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Evidence::Arp { mac } => write!(formatter, "ARP reply from {mac}"),
            Evidence::Reply(answer) => write!(formatter, "{answer}"),
            Evidence::Unreachable { code: 3 } => write!(formatter, "port unreachable"),
            Evidence::Unreachable { code } => write!(formatter, "unreachable, code {code}"),
        }
    }
}

pub struct Settings {
    /// Packets per second.
    pub rate: u32,
    /// The first round and the retries.
    pub rounds: u32,
    /// How long to wait for late answers after each round.
    pub wait: Timing,
    /// The least time between two probes to the same target, so that an answer to the
    /// first can arrive and spare the others. Zero sends in plain random order.
    pub spacing: Timing,
}

/// A time the sweep takes from the measured round trip, or a fixed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timing {
    /// The timeout of the round trip measured so far.
    Measured,
    Fixed(Duration),
}

impl Timing {
    pub fn duration(self, measured_timeout: Duration) -> Duration {
        match self {
            Timing::Measured => measured_timeout,
            Timing::Fixed(duration) => duration,
        }
    }
}

/// One of our Layer 2 segments and the targets on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub interface: String,
    pub index: u32,
    pub mac: Mac,
    /// Our address on the segment.
    pub address: Ipv4Addr,
    pub targets: Vec<Ipv4Addr>,
}

impl Segment {
    pub fn path(&self) -> PathKey {
        PathKey { interface: self.index, gateway: None }
    }

    /// The segment's targets as IP probes reach them.
    pub fn ip_targets(&self) -> Vec<IpTarget> {
        let mut targets = Vec::new();
        for &address in &self.targets {
            targets.push(IpTarget { address, source: self.address, path: self.path() });
        }
        targets
    }
}

/// A target that gets IP probes, our address on the way to it, and the path there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpTarget {
    pub address: Ipv4Addr,
    pub source: Ipv4Addr,
    pub path: PathKey,
}

/// The targets sorted by how they are probed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub segments: Vec<Segment>,
    pub ip_targets: Vec<IpTarget>,
    /// This machine's own addresses: nothing to discover, but their ports can be scanned.
    pub own: Vec<IpTarget>,
    /// Broadcast addresses.
    pub skipped: Vec<Ipv4Addr>,
    pub no_route: Vec<Ipv4Addr>,
}

/// Sorts the addresses by how the kernel reaches them.
pub fn plan(addresses: &BTreeSet<Ipv4Addr>, router: &mut Router) -> io::Result<Plan> {
    let mut plan = Plan::default();
    for &address in addresses {
        let route = router.route(address)?;
        let reach = router.classify(route.as_ref());
        let link = route.as_ref().and_then(|route| route.interface_index).and_then(|index| router.link(index));
        assign(&mut plan, address, route.as_ref(), &reach, link);
    }
    Ok(plan)
}

/// Files one address under ARP on its segment, IP probes, own, skipped or no route.
fn assign(plan: &mut Plan, address: Ipv4Addr, route: Option<&Route>, reach: &Reach, link: Option<&Link>) {
    let source = route.and_then(|route| route.source);
    match reach {
        Reach::Own => match ip_target(address, route) {
            Some(target) => plan.own.push(target),
            None => plan.skipped.push(address),
        },
        Reach::Broadcast => plan.skipped.push(address),
        Reach::NoRoute => plan.no_route.push(address),
        Reach::Layer2 { .. } => match (link, link.and_then(|link| link.mac), source) {
            (Some(link), Some(mac), Some(source)) => add_to_segment(plan, link, mac, source, address),
            _ => add_ip_target(plan, address, route),
        },
        Reach::PointToPoint { .. } | Reach::Routed { .. } => add_ip_target(plan, address, route),
    }
}

fn add_to_segment(plan: &mut Plan, link: &Link, mac: Mac, source: Ipv4Addr, address: Ipv4Addr) {
    match plan.segments.iter_mut().find(|segment| segment.index == link.index) {
        Some(segment) => segment.targets.push(address),
        None => plan.segments.push(Segment {
            interface: link.name.clone(),
            index: link.index,
            mac,
            address: source,
            targets: vec![address],
        }),
    }
}

fn add_ip_target(plan: &mut Plan, address: Ipv4Addr, route: Option<&Route>) {
    match ip_target(address, route) {
        Some(target) => plan.ip_targets.push(target),
        None => plan.no_route.push(address),
    }
}

/// The kernel names a source address and an interface for every route it would use;
/// without them, the address counts as having no route.
fn ip_target(address: Ipv4Addr, route: Option<&Route>) -> Option<IpTarget> {
    let route = route?;
    let source = route.source?;
    let path = PathKey::of(route)?;
    Some(IpTarget { address, source, path })
}

/// The targets of the IP sweep before a port scan: those that only IP probes reach, our
/// own addresses, and the hosts ARP found, whose answers to IP probes give the scan its
/// triggers.
pub fn ip_targets_for_scan(plan: &Plan, arp_found: &Found) -> Vec<IpTarget> {
    let mut targets = plan.ip_targets.clone();
    targets.extend(plan.own.iter().copied());
    for segment in &plan.segments {
        for target in segment.ip_targets() {
            if arp_found.contains_key(&target.address) {
                targets.push(target);
            }
        }
    }
    targets
}

/// How a live host showed itself: the first answer, and the time since the last probe
/// sent to it before, if there was one in the same round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub evidence: Evidence,
    pub round_trip: Option<Duration>,
}

/// The live hosts found, by address.
pub type Found = BTreeMap<Ipv4Addr, Sighting>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;
    use crate::system::kernel::{RouteKind, MAIN_TABLE};

    const MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x17]);

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn wifi() -> Link {
        Link {
            index: 2,
            name: String::from("wlp3s0"),
            does_arp: true,
            mac: Some(MAC),
        }
    }

    fn route(source: Option<&str>) -> Route {
        Route {
            kind: RouteKind::Unicast,
            destination: Network::host(ip("203.0.113.1")),
            gateway: None,
            interface_index: Some(2),
            source: source.map(ip),
            priority: 0,
            table: MAIN_TABLE,
        }
    }

    fn layer2() -> Reach {
        Reach::Layer2 { interface: String::from("wlp3s0") }
    }

    #[test]
    fn targets_on_our_segment_are_grouped_for_arp() {
        let mut plan = Plan::default();
        let route = route(Some("203.0.113.17"));
        assign(&mut plan, ip("203.0.113.1"), Some(&route), &layer2(), Some(&wifi()));
        assign(&mut plan, ip("203.0.113.2"), Some(&route), &layer2(), Some(&wifi()));
        assert_eq!(
            plan.segments,
            vec![Segment {
                interface: String::from("wlp3s0"),
                index: 2,
                mac: MAC,
                address: ip("203.0.113.17"),
                targets: vec![ip("203.0.113.1"), ip("203.0.113.2")],
            }]
        );
        assert!(plan.ip_targets.is_empty());
    }

    #[test]
    fn without_a_mac_targets_on_our_segment_get_ip_probes() {
        let route = route(Some("203.0.113.17"));
        let mut plan = Plan::default();
        let mut no_mac = wifi();
        no_mac.mac = None;
        assign(&mut plan, ip("203.0.113.2"), Some(&route), &layer2(), Some(&no_mac));
        let sources: Vec<Ipv4Addr> = plan.ip_targets.iter().map(|target| target.source).collect();
        assert_eq!(sources, vec![ip("203.0.113.17")]);
        assert!(plan.segments.is_empty());
    }

    #[test]
    fn before_a_scan_hosts_found_by_arp_get_ip_probes_too() {
        let routed = IpTarget { address: ip("198.51.100.5"), source: ip("192.0.2.201"), path: PathKey { interface: 7, gateway: None } };
        let own = IpTarget { address: ip("203.0.113.17"), source: ip("203.0.113.17"), path: PathKey { interface: 1, gateway: None } };
        let segment = Segment {
            interface: String::from("wlp3s0"),
            index: 2,
            mac: MAC,
            address: ip("203.0.113.17"),
            targets: vec![ip("203.0.113.1"), ip("203.0.113.2")],
        };
        let plan = Plan { segments: vec![segment], ip_targets: vec![routed], own: vec![own], ..Plan::default() };
        let mut arp_found = Found::new();
        arp_found.insert(ip("203.0.113.2"), Sighting { evidence: Evidence::Arp { mac: MAC }, round_trip: None });
        let on_segment = IpTarget { address: ip("203.0.113.2"), source: ip("203.0.113.17"), path: PathKey { interface: 2, gateway: None } };
        assert_eq!(ip_targets_for_scan(&plan, &arp_found), vec![routed, own, on_segment]);
    }

    #[test]
    fn routed_own_and_unroutable_addresses() {
        let mut plan = Plan::default();
        let routed = Reach::Routed { gateway: ip("192.0.2.1"), interface: String::from("tun0") };
        assign(&mut plan, ip("198.51.100.5"), Some(&route(Some("192.0.2.201"))), &routed, None);
        assign(&mut plan, ip("198.51.100.6"), Some(&route(None)), &routed, None);
        assign(&mut plan, ip("203.0.113.17"), Some(&route(Some("203.0.113.17"))), &Reach::Own, None);
        assign(&mut plan, ip("203.0.113.255"), None, &Reach::Broadcast, None);
        assign(&mut plan, ip("198.51.100.77"), None, &Reach::NoRoute, None);
        let path = PathKey { interface: 2, gateway: None };
        assert_eq!(plan.ip_targets, vec![IpTarget { address: ip("198.51.100.5"), source: ip("192.0.2.201"), path }]);
        assert_eq!(plan.own, vec![IpTarget { address: ip("203.0.113.17"), source: ip("203.0.113.17"), path }]);
        assert_eq!(plan.skipped, vec![ip("203.0.113.255")]);
        assert_eq!(plan.no_route, vec![ip("198.51.100.6"), ip("198.51.100.77")]);
    }
}
