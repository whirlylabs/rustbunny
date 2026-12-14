//! Sending probes over raw sockets (needs CAP_NET_RAW), and two threads that read what
//! arrives and pass on what answers this run, with the time it arrived.

use crate::packet::{self, Ipv4Packet, OutgoingTcp};
use crate::probe::matcher::{Matcher, Purpose, Reply};
use crate::probe::Probe;
use crate::raw;
use socket2::{Protocol, Socket};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Instant;

/// An answer, the address it came from, and when it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub address: Ipv4Addr,
    pub reply: Reply,
    pub at: Instant,
}

pub struct Prober {
    tcp: Socket,
    icmp: Socket,
    udp: UdpSocket,
    matcher: Matcher,
    /// Our address on the way to each target, for the TCP checksum.
    sources: BTreeMap<Ipv4Addr, Ipv4Addr>,
}

impl Prober {
    /// Opens the sockets and starts the threads reading answers. Each answer goes to
    /// `deliver`; a thread stops when `deliver` returns false.
    pub fn open<F>(sources: BTreeMap<Ipv4Addr, Ipv4Addr>, deliver: F) -> io::Result<Prober>
    where
        F: Fn(Received) -> bool + Clone + Send + 'static,
    {
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let matcher = Matcher::new(udp.local_addr()?.port());
        let tcp = raw::socket(Protocol::TCP)?;
        let icmp = raw::socket(Protocol::ICMPV4)?;
        let tcp_matcher = matcher.clone();
        let tcp_reply = move |packet: &Ipv4Packet<'_>| {
            let segment = packet::parse_tcp(packet.payload)?;
            tcp_matcher.tcp_reply(packet.source, &segment)
        };
        let icmp_matcher = matcher.clone();
        let icmp_reply = move |packet: &Ipv4Packet<'_>| {
            let icmp = packet::parse_icmp(packet.payload)?;
            icmp_matcher.icmp_reply(packet.source, &icmp)
        };
        read_replies(tcp.try_clone()?, tcp_reply, deliver.clone());
        read_replies(icmp.try_clone()?, icmp_reply, deliver);
        Ok(Prober { tcp, icmp, udp, matcher, sources })
    }

    /// A SYN asking whether `port` is open. A probe the kernel refuses is lost like one
    /// dropped on the way.
    pub fn send_port_probe(&self, target: Ipv4Addr, port: u16) {
        self.send_tcp(target, &self.matcher.port_probe(target, port));
    }

    /// Sends `probe` as a trigger or discovery probe carrying `batch`. A UDP probe carries
    /// no batch: the "port unreachable" answering it can't tell which batch it closes.
    pub fn send(&self, target: Ipv4Addr, probe: Probe, purpose: Purpose, batch: u16) {
        let identifier = self.matcher.icmp_identifier(target, purpose);
        match probe {
            Probe::Echo => raw::send(&self.icmp, target, &packet::echo_request(identifier, batch)),
            Probe::Timestamp => raw::send(&self.icmp, target, &packet::timestamp_request(identifier, batch)),
            Probe::Syn(port) => self.send_tcp(target, &self.matcher.syn(target, port, purpose, batch)),
            Probe::Ack(port) => self.send_tcp(target, &self.matcher.ack(target, port, purpose, batch)),
            Probe::Udp(port) => {
                let _ = self.udp.send_to(&[], (target, port));
            }
        }
    }

    fn send_tcp(&self, target: Ipv4Addr, header: &OutgoingTcp) {
        let source = self.sources.get(&target).copied().unwrap_or(Ipv4Addr::UNSPECIFIED);
        raw::send(&self.tcp, target, &packet::tcp(source, target, header));
    }
}

/// Passes on the packets that `reply` recognises as answers to this run.
fn read_replies<R, F>(socket: Socket, reply: R, deliver: F)
where
    R: Fn(&Ipv4Packet<'_>) -> Option<Reply> + Send + 'static,
    F: Fn(Received) -> bool + Send + 'static,
{
    raw::read_packets(socket, move |packet, at| match reply(packet) {
        Some(reply) => deliver(Received { address: packet.source, reply, at }),
        None => true,
    });
}
