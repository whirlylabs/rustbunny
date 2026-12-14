//! The ARP sweep of one of our Layer 2 segments: an ARP request per target, broadcast on
//! the segment's interface through a packet socket (needs CAP_NET_RAW). Any ARP message
//! a target sends, reply or request of its own, shows that it is alive.

use crate::packet::{self, Mac, ARP_REPLY, ARP_REQUEST, ETHERTYPE_ARP};
use crate::discover::rounds::{self, Heard, ProbeSender};
use crate::discover::{Evidence, Found, Segment, Settings};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Instant;

pub fn sweep(segment: &Segment, settings: &Settings) -> io::Result<Found> {
    let protocol = Protocol::from(i32::from(ETHERTYPE_ARP.to_be()));
    // A datagram packet socket: the kernel adds and strips the Ethernet header.
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, Some(protocol))?;
    let (heard, answers) = mpsc::channel();
    read_arp(socket.try_clone()?, heard);
    let sender = ArpSender { socket, broadcast: broadcast_on(segment.index), mac: segment.mac, address: segment.address };
    Ok(rounds::run(&sender, &segment.targets, &[()], &answers, settings))
}

struct ArpSender {
    socket: Socket,
    broadcast: SockAddr,
    mac: Mac,
    address: Ipv4Addr,
}

impl ProbeSender for ArpSender {
    type Probe = ();

    /// A request the kernel refuses is lost like one dropped on the way; the next round
    /// sends it again.
    fn send(&self, target: Ipv4Addr, _probe: ()) {
        let request = packet::arp_request(self.mac, self.address, target);
        let _ = self.socket.send_to(&request, &self.broadcast);
    }
}

/// Passes on every ARP message's sender in a thread of its own. The socket sees ARP on
/// all interfaces, our own requests included; the rounds keep only our targets.
fn read_arp(mut socket: Socket, heard: Sender<Heard>) {
    thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        loop {
            let Ok(length) = socket.read(&mut buffer) else {
                return;
            };
            let at = Instant::now();
            let Some(arp) = packet::parse_arp(&buffer[..length]) else {
                continue;
            };
            let from_a_host = arp.operation == ARP_REPLY || arp.operation == ARP_REQUEST;
            if !from_a_host || arp.sender.is_unspecified() {
                continue;
            }
            let evidence = Evidence::Arp { mac: arp.sender_mac };
            if heard.send(Heard { address: arp.sender, evidence, at }).is_err() {
                return;
            }
        }
    });
}

/// The Ethernet broadcast address on one interface, as a packet socket's destination.
/// socket2 has no constructor for link-layer addresses, so it is written into the
/// address storage by hand.
fn broadcast_on(interface_index: u32) -> SockAddr {
    let mut hardware_address = [0u8; 8];
    hardware_address[..6].copy_from_slice(&Mac::BROADCAST.0);
    let link_layer = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::c_ushort,
        sll_protocol: ETHERTYPE_ARP.to_be(),
        sll_ifindex: interface_index as libc::c_int,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: hardware_address,
    };
    // SAFETY: sockaddr_storage is plain data, so all zeroes is a valid value; it is larger
    // than sockaddr_ll and aligned for it, so the write stays inside it. The family
    // (AF_PACKET), contents and length given to SockAddr all describe a sockaddr_ll.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_ll>(), link_layer);
        SockAddr::new(storage, std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t)
    }
}
