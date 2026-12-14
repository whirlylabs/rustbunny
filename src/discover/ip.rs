//! The IP sweep: probes that a live host answers even when it filters much. Only answers
//! from the target itself count; an error from a router on the way says nothing about
//! the host.

use crate::probe::matcher::{Purpose, Reply};
use crate::probe::prober::{Prober, Received};
use crate::probe::Probe;
use crate::discover::rounds::{self, Heard, ProbeSender};
use crate::discover::{Evidence, Found, IpTarget, Settings};
use std::io;
use std::net::Ipv4Addr;
use std::sync::mpsc;

/// nmap's default for UDP pings, for the same reason: rarely used, so closed.
const UDP_PORT: u16 = 40125;

/// ICMP queries, SYNs to common services (PortBunny's trigger candidates), ACKs that
/// stateless filters let through, and UDP to a port that is almost never open, which a
/// live host answers with "port unreachable". Each round sends them in random order.
pub const PROBES: [Probe; 16] = [
    Probe::Echo,
    Probe::Timestamp,
    Probe::Syn(80),
    Probe::Syn(25),
    Probe::Syn(22),
    Probe::Syn(443),
    Probe::Syn(21),
    Probe::Syn(113),
    Probe::Syn(23),
    Probe::Syn(53),
    Probe::Syn(554),
    Probe::Syn(3389),
    Probe::Syn(445),
    Probe::Ack(80),
    Probe::Ack(65535),
    Probe::Udp(UDP_PORT),
];

pub fn sweep(targets: &[IpTarget], settings: &Settings) -> io::Result<Found> {
    let (heard, answers) = mpsc::channel();
    let deliver = move |received: Received| match evidence(received.reply) {
        Some(evidence) => heard.send(Heard { address: received.address, evidence, at: received.at }).is_ok(),
        None => true,
    };
    let sources = targets.iter().map(|target| (target.address, target.source)).collect();
    let sender = Discovery(Prober::open(sources, deliver)?);
    let addresses: Vec<Ipv4Addr> = targets.iter().map(|target| target.address).collect();
    Ok(rounds::run(&sender, &addresses, &PROBES, &answers, settings))
}

/// What a reply shows about its host: answers to discovery's probes, and "unreachable"
/// errors from the host itself.
fn evidence(reply: Reply) -> Option<Evidence> {
    match reply {
        Reply::Trigger { purpose: Purpose::Discovery, answer, .. } => Some(Evidence::Reply(answer)),
        Reply::Unreachable { code } => Some(Evidence::Unreachable { code }),
        Reply::Trigger { purpose: Purpose::Scan, .. } | Reply::Port { .. } => None,
    }
}

/// Sends the sweep's probes as discovery probes; the batch ID means nothing here.
struct Discovery(Prober);

impl ProbeSender for Discovery {
    type Probe = Probe;

    /// A probe the kernel refuses is lost like one dropped on the way; the next round
    /// sends it again.
    fn send(&self, target: Ipv4Addr, probe: Probe) {
        self.0.send(target, probe, Purpose::Discovery, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Answer;

    #[test]
    fn answers_to_discovery_probes_and_unreachables_show_a_live_host() {
        let answer = Answer::SynAck { port: 443 };
        let discovery = Reply::Trigger { purpose: Purpose::Discovery, batch: 0, answer };
        assert_eq!(evidence(discovery), Some(Evidence::Reply(answer)));
        assert_eq!(evidence(Reply::Unreachable { code: 3 }), Some(Evidence::Unreachable { code: 3 }));
    }

    #[test]
    fn answers_to_the_port_scan_are_not_the_sweeps() {
        let scan = Reply::Trigger { purpose: Purpose::Scan, batch: 0, answer: Answer::EchoReply };
        assert_eq!(evidence(scan), None);
        assert_eq!(evidence(Reply::Port { port: 22, open: true }), None);
    }
}
