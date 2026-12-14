//! Tells this run's answers from all other packets, without remembering what was sent.
//! The numbers a probe carries are keyed hashes of target, port and purpose, under a key
//! made at random for each run:
//!
//! - Port probes are SYNs from `probe_port` whose sequence number is the hash. A SYN-ACK
//!   (open) or RST-ACK (closed) acknowledges it + 1.
//! - Triggers and discovery's probes go out from one of `TRIGGER_PORTS` ports after
//!   `probe_port`, chosen by the batch ID, so that triggers in flight at the same time to
//!   the same port are separate connections. Otherwise a SYN-ACK trigger would meet the
//!   half-open connection the one before left on the host, and stateful firewalls on the
//!   way would see one connection. A TCP one carries 16 bits of hash and the batch ID: a
//!   SYN in its sequence number (answers acknowledge it + 1), an ACK in its
//!   acknowledgement number (the RST answering it carries it as sequence number). An ICMP
//!   query carries 16 bits of hash as identifier and the batch ID as sequence number.
//! - UDP probes go out from our UDP socket's port, which the "port unreachable" quotes.
//!
//! Only "unreachable" errors from the target itself count: an error from a router on the
//! way says nothing about the host.

use crate::packet::{Icmp, IcmpReply, OutgoingTcp, TcpSegment, ACK, RST, SYN, TCP, UDP};
use crate::probe::Answer;
use crate::random::{self, Random};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::Ipv4Addr;

/// Who sent a trigger: discovery or the port scan. A late answer to discovery's probes
/// must not pass for the answer to a scan batch with the same ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    Discovery,
    Scan,
}

/// An answer to one of this run's probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// To a port probe: SYN-ACK (open) or RST (closed).
    Port { port: u16, open: bool },
    /// To a trigger or a discovery probe, with the batch ID it carried.
    Trigger { purpose: Purpose, batch: u16, answer: Answer },
    /// "Destination unreachable" from the target itself about one of our probes. It
    /// quotes only the probe's ports, so it carries no batch ID.
    Unreachable { code: u8 },
}

/// ICMP queries have no port; their hash takes this one.
const ICMP_PORT: u16 = 0;

/// How many source ports triggers take turns on. A port comes round again only after
/// this many batches, long after its previous trigger was answered or lost.
const TRIGGER_PORTS: u16 = 1024;

#[derive(Clone)]
pub struct Matcher {
    probe_port: u16,
    udp_port: u16,
    key: RandomState,
}

impl Matcher {
    pub fn new(udp_port: u16) -> Matcher {
        let mut random = Random::new(random::seed());
        let probe_port = 40000 + random.below(20000) as u16;
        Matcher { probe_port, udp_port, key: RandomState::new() }
    }

    pub fn port_probe(&self, target: Ipv4Addr, port: u16) -> OutgoingTcp {
        OutgoingTcp {
            source_port: self.probe_port,
            destination_port: port,
            sequence: self.port_cookie(target, port),
            acknowledgement: 0,
            flags: SYN,
        }
    }

    pub fn syn(&self, target: Ipv4Addr, port: u16, purpose: Purpose, batch: u16) -> OutgoingTcp {
        OutgoingTcp {
            source_port: self.trigger_port(batch),
            destination_port: port,
            sequence: self.trigger_number(target, port, purpose, batch),
            acknowledgement: 0,
            flags: SYN,
        }
    }

    pub fn ack(&self, target: Ipv4Addr, port: u16, purpose: Purpose, batch: u16) -> OutgoingTcp {
        OutgoingTcp {
            source_port: self.trigger_port(batch),
            destination_port: port,
            sequence: 0,
            acknowledgement: self.trigger_number(target, port, purpose, batch),
            flags: ACK,
        }
    }

    pub fn icmp_identifier(&self, target: Ipv4Addr, purpose: Purpose) -> u16 {
        self.tag(target, ICMP_PORT, purpose)
    }

    pub fn tcp_reply(&self, source: Ipv4Addr, segment: &TcpSegment) -> Option<Reply> {
        if segment.destination_port == self.probe_port {
            return self.port_reply(source, segment);
        }
        if self.is_trigger_port(segment.destination_port) {
            return self.trigger_reply(source, segment);
        }
        None
    }

    pub fn icmp_reply(&self, source: Ipv4Addr, icmp: &Icmp) -> Option<Reply> {
        match icmp {
            Icmp::EchoReply(reply) => self.query_reply(source, reply, Answer::EchoReply),
            Icmp::TimestampReply(reply) => self.query_reply(source, reply, Answer::TimestampReply),
            Icmp::Unreachable { code, quoted } => {
                let from_target = quoted.destination == source;
                let our_udp = quoted.protocol == UDP && quoted.source_port == self.udp_port;
                let our_tcp = quoted.protocol == TCP
                    && (quoted.source_port == self.probe_port || self.is_trigger_port(quoted.source_port));
                if from_target && (our_udp || our_tcp) {
                    Some(Reply::Unreachable { code: *code })
                } else {
                    None
                }
            }
        }
    }

    /// A SYN-ACK (open) or RST-ACK (closed) acknowledging the probe's cookie + 1.
    fn port_reply(&self, source: Ipv4Addr, segment: &TcpSegment) -> Option<Reply> {
        let port = segment.source_port;
        let has = |flag: u8| segment.flags & flag != 0;
        if !has(ACK) || segment.acknowledgement != self.port_cookie(source, port).wrapping_add(1) {
            return None;
        }
        if has(SYN) {
            return Some(Reply::Port { port, open: true });
        }
        if has(RST) {
            return Some(Reply::Port { port, open: false });
        }
        None
    }

    /// A SYN-ACK or RST-ACK to a SYN acknowledges its number + 1; a RST to an ACK carries
    /// its number as sequence number.
    fn trigger_reply(&self, source: Ipv4Addr, segment: &TcpSegment) -> Option<Reply> {
        let port = segment.source_port;
        let has = |flag: u8| segment.flags & flag != 0;
        let (number, answer) = if has(ACK) && has(SYN) {
            (segment.acknowledgement.wrapping_sub(1), Answer::SynAck { port })
        } else if has(ACK) && has(RST) {
            (segment.acknowledgement.wrapping_sub(1), Answer::Reset { port })
        } else if has(RST) {
            (segment.sequence, Answer::ResetToAck { port })
        } else {
            return None;
        };
        let batch = number as u16;
        if self.trigger_port(batch) != segment.destination_port {
            return None;
        }
        let purpose = self.purpose_of((number >> 16) as u16, source, port)?;
        Some(Reply::Trigger { purpose, batch, answer })
    }

    fn query_reply(&self, source: Ipv4Addr, reply: &IcmpReply, answer: Answer) -> Option<Reply> {
        let purpose = self.purpose_of(reply.identifier, source, ICMP_PORT)?;
        Some(Reply::Trigger { purpose, batch: reply.sequence, answer })
    }

    /// The source port of the trigger closing batch `batch`.
    fn trigger_port(&self, batch: u16) -> u16 {
        self.probe_port + 1 + batch % TRIGGER_PORTS
    }

    fn is_trigger_port(&self, port: u16) -> bool {
        let first = self.probe_port + 1;
        (first..first + TRIGGER_PORTS).contains(&port)
    }

    /// A number only this run can compute for target and port.
    fn port_cookie(&self, target: Ipv4Addr, port: u16) -> u32 {
        self.key.hash_one((target, port)) as u32
    }

    fn tag(&self, target: Ipv4Addr, port: u16, purpose: Purpose) -> u16 {
        self.key.hash_one((target, port, purpose)) as u16
    }

    fn trigger_number(&self, target: Ipv4Addr, port: u16, purpose: Purpose, batch: u16) -> u32 {
        (u32::from(self.tag(target, port, purpose)) << 16) | u32::from(batch)
    }

    fn purpose_of(&self, tag: u16, source: Ipv4Addr, port: u16) -> Option<Purpose> {
        [Purpose::Discovery, Purpose::Scan].into_iter().find(|purpose| self.tag(source, port, *purpose) == tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Quoted;

    const TARGET: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 5);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn matcher() -> Matcher {
        Matcher { probe_port: 41000, udp_port: 52000, key: RandomState::new() }
    }

    /// The segment a host sends back from `port` to our `to_port`.
    fn answer(to_port: u16, port: u16, sequence: u32, acknowledgement: u32, flags: u8) -> TcpSegment {
        TcpSegment { source_port: port, destination_port: to_port, sequence, acknowledgement, flags }
    }

    #[test]
    fn a_syn_ack_to_a_port_probe_means_open_and_a_rst_closed() {
        let matcher = matcher();
        let probe = matcher.port_probe(TARGET, 443);
        let acknowledged = probe.sequence.wrapping_add(1);
        let open = answer(41000, 443, 0, acknowledged, SYN | ACK);
        let closed = answer(41000, 443, 0, acknowledged, RST | ACK);
        assert_eq!(matcher.tcp_reply(TARGET, &open), Some(Reply::Port { port: 443, open: true }));
        assert_eq!(matcher.tcp_reply(TARGET, &closed), Some(Reply::Port { port: 443, open: false }));
    }

    #[test]
    fn port_answers_must_acknowledge_the_cookie_of_their_host_and_port() {
        let matcher = matcher();
        let acknowledged = matcher.port_probe(TARGET, 443).sequence.wrapping_add(1);
        assert_eq!(matcher.tcp_reply(TARGET, &answer(41000, 22, 0, acknowledged, SYN | ACK)), None);
        assert_eq!(matcher.tcp_reply(ROUTER, &answer(41000, 443, 0, acknowledged, SYN | ACK)), None);
        assert_eq!(matcher.tcp_reply(TARGET, &answer(41002, 443, 0, acknowledged, SYN | ACK)), None);
        assert_eq!(matcher.tcp_reply(TARGET, &answer(41000, 443, 0, acknowledged, SYN)), None);
        assert_eq!(matcher.tcp_reply(TARGET, &answer(41000, 443, 0, acknowledged, ACK)), None);
    }

    #[test]
    fn answers_to_syn_triggers_give_purpose_batch_and_answer() {
        let matcher = matcher();
        for purpose in [Purpose::Discovery, Purpose::Scan] {
            let acknowledged = matcher.syn(TARGET, 80, purpose, 7).sequence.wrapping_add(1);
            assert_eq!(
                matcher.tcp_reply(TARGET, &answer(41008, 80, 0, acknowledged, SYN | ACK)),
                Some(Reply::Trigger { purpose, batch: 7, answer: Answer::SynAck { port: 80 } })
            );
            assert_eq!(
                matcher.tcp_reply(TARGET, &answer(41008, 80, 0, acknowledged, RST | ACK)),
                Some(Reply::Trigger { purpose, batch: 7, answer: Answer::Reset { port: 80 } })
            );
            assert_eq!(matcher.tcp_reply(ROUTER, &answer(41008, 80, 0, acknowledged, SYN | ACK)), None);
            assert_eq!(matcher.tcp_reply(TARGET, &answer(41009, 80, 0, acknowledged, SYN | ACK)), None);
        }
    }

    #[test]
    fn a_rst_to_an_ack_trigger_carries_its_number_as_sequence() {
        let matcher = matcher();
        let number = matcher.ack(TARGET, 80, Purpose::Scan, 9).acknowledgement;
        assert_eq!(
            matcher.tcp_reply(TARGET, &answer(41010, 80, number, 0, RST)),
            Some(Reply::Trigger { purpose: Purpose::Scan, batch: 9, answer: Answer::ResetToAck { port: 80 } })
        );
        assert_eq!(matcher.tcp_reply(TARGET, &answer(41010, 81, number, 0, RST)), None);
    }

    #[test]
    fn icmp_replies_must_carry_the_identifier_of_their_host() {
        let matcher = matcher();
        let identifier = matcher.icmp_identifier(TARGET, Purpose::Scan);
        let ours = IcmpReply { identifier, sequence: 3 };
        assert_eq!(
            matcher.icmp_reply(TARGET, &Icmp::EchoReply(ours)),
            Some(Reply::Trigger { purpose: Purpose::Scan, batch: 3, answer: Answer::EchoReply })
        );
        assert_eq!(
            matcher.icmp_reply(TARGET, &Icmp::TimestampReply(ours)),
            Some(Reply::Trigger { purpose: Purpose::Scan, batch: 3, answer: Answer::TimestampReply })
        );
        let someone_elses = IcmpReply { identifier: identifier.wrapping_add(1), sequence: 3 };
        assert_eq!(matcher.icmp_reply(TARGET, &Icmp::EchoReply(someone_elses)), None);
        assert_eq!(matcher.icmp_reply(ROUTER, &Icmp::EchoReply(ours)), None);
    }

    #[test]
    fn only_unreachable_errors_from_the_target_about_our_probes_count() {
        let matcher = matcher();
        let quoted = Quoted { destination: TARGET, protocol: UDP, source_port: 52000, destination_port: 40125 };
        let error = |code: u8, quoted: Quoted| Icmp::Unreachable { code, quoted };
        assert_eq!(matcher.icmp_reply(TARGET, &error(3, quoted)), Some(Reply::Unreachable { code: 3 }));
        assert_eq!(matcher.icmp_reply(ROUTER, &error(1, quoted)), None); // host unreachable, from a router
        let other_port = Quoted { source_port: 53, ..quoted };
        assert_eq!(matcher.icmp_reply(TARGET, &error(3, other_port)), None);
        let our_trigger = Quoted { protocol: TCP, source_port: 41500, destination_port: 445, ..quoted };
        assert_eq!(matcher.icmp_reply(TARGET, &error(13, our_trigger)), Some(Reply::Unreachable { code: 13 }));
        let our_port_probe = Quoted { source_port: 41000, ..our_trigger };
        assert_eq!(matcher.icmp_reply(TARGET, &error(13, our_port_probe)), Some(Reply::Unreachable { code: 13 }));
    }

    #[test]
    fn triggers_take_turns_on_their_ports_after_the_probe_port() {
        let matcher = matcher();
        assert_eq!(matcher.syn(TARGET, 22, Purpose::Scan, 0).source_port, 41001);
        assert_eq!(matcher.syn(TARGET, 22, Purpose::Scan, 1).source_port, 41002);
        assert_eq!(matcher.ack(TARGET, 22, Purpose::Scan, 1023).source_port, 41001 + 1023);
        assert_eq!(matcher.syn(TARGET, 22, Purpose::Scan, 1024).source_port, 41001);
    }

    #[test]
    fn random_matchers_keep_the_trigger_ports_after_the_probe_port_and_in_range() {
        let matcher = Matcher::new(52000);
        assert!((40000..60000).contains(&matcher.probe_port));
        assert!(!matcher.is_trigger_port(matcher.probe_port));
        assert!(matcher.is_trigger_port(matcher.trigger_port(u16::MAX)));
    }
}
