//! The live hosts as text: one line per host, its address and what showed it alive, and
//! notes for a person: how many answered, many addresses answering ARP with the same MAC
//! (a router answering for them: proxy ARP), and addresses without a route.

use crate::packet::Mac;
use crate::discover::{Evidence, Found, Plan, Sighting};
use std::collections::BTreeMap;
use std::fmt::Write;

/// From this many addresses with one MAC on, the note on proxy ARP appears.
const PROXY_ARP_ADDRESSES: usize = 4;

/// "198.51.100.20 SYN-ACK from port 443": the address first, as in the scan's lines.
pub fn hosts(found: &Found) -> String {
    let mut text = String::new();
    for (address, sighting) in found {
        writeln!(text, "{address} {}", sighting.evidence).unwrap();
    }
    text
}

/// The trigger a host starts the scan with, from what it answered in discovery:
/// "SYN to port 22, answered by SYN-ACK". A host that answered no IP probe, or only with
/// an ICMP unreachable, has none of its own.
pub fn first_trigger(sighting: Option<&Sighting>) -> String {
    match sighting.map(|sighting| sighting.evidence) {
        Some(Evidence::Reply(answer)) => format!("{}, answered by {}", answer.probe(), answer.kind()),
        _ => "none of its own, borrows from another host on its path".to_string(),
    }
}

pub fn notes(found: &Found, plan: &Plan) -> String {
    let swept = plan.ip_targets.len() + plan.segments.iter().map(|segment| segment.targets.len()).sum::<usize>();
    let mut text = String::new();
    writeln!(text, "{} of {} addresses are alive.", found.len(), swept).unwrap();
    for (mac, count) in shared_macs(found) {
        writeln!(text, "{count} addresses answered ARP with {mac}: probably a router answering for them (proxy ARP).").unwrap();
    }
    if !plan.no_route.is_empty() {
        writeln!(text, "No route to {} addresses; they were not probed.", plan.no_route.len()).unwrap();
    }
    text
}

fn shared_macs(found: &Found) -> Vec<(Mac, usize)> {
    let mut counts: BTreeMap<Mac, usize> = BTreeMap::new();
    for sighting in found.values() {
        if let Evidence::Arp { mac } = sighting.evidence {
            *counts.entry(mac).or_default() += 1;
        }
    }
    counts.into_iter().filter(|(_, count)| *count >= PROXY_ARP_ADDRESSES).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use crate::discover::IpTarget;
    use crate::probe::Answer;
    use crate::system::route::PathKey;

    fn seen(evidence: Evidence) -> Sighting {
        Sighting { evidence, round_trip: None }
    }

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn a_first_trigger_is_the_probe_a_host_answered_and_how() {
        let syn_ack = seen(Evidence::Reply(Answer::SynAck { port: 22 }));
        assert_eq!(first_trigger(Some(&syn_ack)), "SYN to port 22, answered by SYN-ACK");
        let echo = seen(Evidence::Reply(Answer::EchoReply));
        assert_eq!(first_trigger(Some(&echo)), "ICMP echo, answered by echo reply");
        let arp = seen(Evidence::Arp { mac: Mac([0x02, 0, 0, 0, 0, 1]) });
        assert_eq!(first_trigger(Some(&arp)), "none of its own, borrows from another host on its path");
        assert_eq!(first_trigger(None), "none of its own, borrows from another host on its path");
    }

    #[test]
    fn live_hosts_are_listed_with_what_showed_them_alive() {
        let mut found = Found::new();
        found.insert(ip("203.0.113.1"), seen(Evidence::Arp { mac: Mac([0x02, 0, 0, 0, 0, 1]) }));
        found.insert(ip("198.51.100.20"), seen(Evidence::Reply(Answer::SynAck { port: 443 })));
        let plan = Plan {
            ip_targets: vec![IpTarget { address: ip("198.51.100.20"), source: ip("192.0.2.201"), path: PathKey { interface: 7, gateway: None } }; 3],
            no_route: vec![ip("198.51.100.77")],
            ..Plan::default()
        };
        let hosts_expected = "198.51.100.20 SYN-ACK from port 443\n203.0.113.1 ARP reply from 02:00:00:00:00:01\n";
        assert_eq!(hosts(&found), hosts_expected);
        let notes_expected = "2 of 3 addresses are alive.\nNo route to 1 addresses; they were not probed.\n";
        assert_eq!(notes(&found, &plan), notes_expected);
    }

    #[test]
    fn many_addresses_with_one_mac_are_noted() {
        let mac = Mac([0x02, 0, 0, 0, 0, 1]);
        let mut found = Found::new();
        for last in 1..=4 {
            found.insert(Ipv4Addr::new(203, 0, 113, last), seen(Evidence::Arp { mac }));
        }
        assert!(notes(&found, &Plan::default()).contains("4 addresses answered ARP with 02:00:00:00:00:01"));
    }
}
