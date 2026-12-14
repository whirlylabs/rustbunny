//! Raw IPv4 sockets, one per protocol; they need CAP_NET_RAW. The kernel adds the IP
//! header to what we send, and hands us every packet of the protocol it receives, IP
//! header included.

use crate::packet::{self, Ipv4Packet};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::thread;
use std::time::Instant;

/// What the kernel may give each raw socket to buffer arriving packets; it caps this at
/// net.core.rmem_max.
const RECEIVE_BUFFER: usize = 8 << 20;

pub fn socket(protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(protocol))?;
    // A smaller buffer than asked for only means answers may be dropped in bursts.
    let _ = socket.set_recv_buffer_size(RECEIVE_BUFFER);
    Ok(socket)
}

/// Sends one packet. A packet the kernel refuses (its buffer is full) is lost like one
/// dropped on the way; the callers' retries and congestion control deal with both.
pub fn send(socket: &Socket, destination: Ipv4Addr, packet: &[u8]) {
    let address = SockAddr::from(SocketAddrV4::new(destination, 0));
    let _ = socket.send_to(packet, &address);
}

/// Reads packets in a thread of its own and passes each, with its arrival time, to
/// `handle`. Stops when `handle` returns false or the socket fails.
pub fn read_packets<F>(mut socket: Socket, mut handle: F)
where
    F: FnMut(&Ipv4Packet<'_>, Instant) -> bool + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = vec![0u8; 65536];
        loop {
            let Ok(length) = socket.read(&mut buffer) else {
                return;
            };
            let at = Instant::now();
            let Some(packet) = packet::parse_ipv4(&buffer[..length]) else {
                continue;
            };
            if !handle(&packet, at) {
                return;
            }
        }
    });
}
