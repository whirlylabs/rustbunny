//! Host names to IPv4 addresses, with the system's resolver.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};

/// The IPv4 addresses `name` resolves to, each once. IPv6 addresses are left out because
/// rustbunny scans IPv4 only.
pub fn ipv4_addresses(name: &str) -> io::Result<Vec<Ipv4Addr>> {
    let mut addresses = Vec::new();
    for socket_address in (name, 0).to_socket_addrs()? {
        if let SocketAddr::V4(socket_address) = socket_address {
            let address = *socket_address.ip();
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    Ok(addresses)
}
