//! The network state of the namespace we run in, read from the kernel over rtnetlink:
//! the links, and the route to a target as `ip route get` shows it. A container with host
//! networking sees the host's. Reading them sends no packets onto any network.

use crate::network::Network;
use crate::packet::Mac;
use crate::system::netlink::{self, Netlink};
use std::io;
use std::net::Ipv4Addr;

const AF_INET: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub does_arp: bool,
    /// The hardware address, for Ethernet-type links.
    pub mac: Option<Mac>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Unicast,
    Local,
    Broadcast,
    /// Unreachable, blackhole, prohibit and the like.
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub kind: RouteKind,
    pub destination: Network,
    pub gateway: Option<Ipv4Addr>,
    pub interface_index: Option<u32>,
    /// Our address that packets on this route are sent from.
    pub source: Option<Ipv4Addr>,
    /// The metric: lower wins.
    pub priority: u32,
    pub table: u32,
}

pub const MAIN_TABLE: u32 = 254;

// rtnetlink message types
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_GETROUTE: u16 = 26;

// Links: struct ifinfomsg (family, type at 2, index at 4, flags at 8), then attributes.
const IFINFOMSG_LENGTH: usize = 16;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const ARPHRD_ETHER: u16 = 1;
const IFF_NOARP: u32 = 0x80;

pub fn links(netlink: &mut Netlink) -> io::Result<Vec<Link>> {
    let messages = netlink.dump(RTM_GETLINK, &[0u8; IFINFOMSG_LENGTH])?;
    let replies = messages.iter().filter(|message| message.kind == RTM_NEWLINK);
    Ok(replies.filter_map(|message| parse_link(&message.body)).collect())
}

/// Ethernet, Wi-Fi and bridges all have the Ethernet type; such a link does ARP unless
/// its NOARP flag is set.
fn parse_link(body: &[u8]) -> Option<Link> {
    let hardware_type = netlink::u16_at(body, 2)?;
    let index = netlink::u32_at(body, 4)?;
    let flags = netlink::u32_at(body, 8)?;
    let mut link = Link {
        index,
        name: String::new(),
        does_arp: hardware_type == ARPHRD_ETHER && flags & IFF_NOARP == 0,
        mac: None,
    };
    for attribute in netlink::attributes(body.get(IFINFOMSG_LENGTH..)?) {
        match attribute.kind {
            IFLA_ADDRESS => link.mac = Mac::from_bytes(attribute.value),
            IFLA_IFNAME => link.name = netlink::text(attribute.value),
            _ => {}
        }
    }
    Some(link)
}

const RTMSG_LENGTH: usize = 12;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
const ENETUNREACH: i32 = 101;
const EHOSTUNREACH: i32 = 113;

/// The route a packet to `target` would take, as `ip route get` shows it; None if the
/// kernel has none.
pub fn route_to(netlink: &mut Netlink, target: Ipv4Addr) -> io::Result<Option<Route>> {
    let mut request = vec![0u8; RTMSG_LENGTH];
    request[0] = AF_INET;
    request[1] = 32;
    request.extend(netlink::attribute(RTA_DST, &target.octets()));
    match netlink.ask(RTM_GETROUTE, &request) {
        Ok(message) => match parse_route(&message.body) {
            Some(route) => Ok(Some(route)),
            None => Err(io::Error::new(io::ErrorKind::InvalidData, "malformed route answer")),
        },
        Err(error) if matches!(error.raw_os_error(), Some(ENETUNREACH | EHOSTUNREACH)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn parse_route(body: &[u8]) -> Option<Route> {
    let prefix = *body.get(1)?;
    let kind = match *body.get(7)? {
        RTN_UNICAST => RouteKind::Unicast,
        RTN_LOCAL => RouteKind::Local,
        RTN_BROADCAST => RouteKind::Broadcast,
        _ => RouteKind::Refused,
    };
    let mut route = Route {
        kind,
        destination: Network::new(Ipv4Addr::UNSPECIFIED, prefix),
        gateway: None,
        interface_index: None,
        source: None,
        priority: 0,
        table: u32::from(*body.get(4)?),
    };
    for attribute in netlink::attributes(body.get(RTMSG_LENGTH..)?) {
        match attribute.kind {
            RTA_DST => {
                if let Some(destination) = netlink::ipv4(attribute.value) {
                    route.destination = Network::new(destination, prefix);
                }
            }
            RTA_GATEWAY => route.gateway = netlink::ipv4(attribute.value),
            RTA_OIF => route.interface_index = netlink::u32_at(attribute.value, 0),
            RTA_PREFSRC => route.source = netlink::ipv4(attribute.value),
            RTA_PRIORITY => route.priority = netlink::u32_at(attribute.value, 0).unwrap_or(0),
            RTA_TABLE => route.table = netlink::u32_at(attribute.value, 0).unwrap_or(route.table),
            _ => {}
        }
    }
    Some(route)
}

// Neighbours: struct ndmsg (family, interface index at 4, state at 8).
#[cfg(test)]
mod tests {
    use super::*;
    use netlink::attribute;

    fn body(header: &[u8], attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut body = header.to_vec();
        for encoded in attributes {
            body.extend(encoded);
        }
        body
    }

    #[test]
    fn a_link_gives_its_name_and_hardware_address() {
        let mut header = [0u8; IFINFOMSG_LENGTH];
        header[2..4].copy_from_slice(&ARPHRD_ETHER.to_ne_bytes());
        header[4..8].copy_from_slice(&9u32.to_ne_bytes());
        let message = body(
            &header,
            &[attribute(IFLA_ADDRESS, &[0x02, 0, 0, 0, 0, 0x09]), attribute(IFLA_IFNAME, b"veth0\0")],
        );
        let link = parse_link(&message).unwrap();
        assert_eq!(
            link,
            Link {
                index: 9,
                name: String::from("veth0"),
                does_arp: true,
                mac: Some(Mac([0x02, 0, 0, 0, 0, 0x09])),
            }
        );
    }

    #[test]
    fn a_link_without_arp() {
        let mut header = [0u8; IFINFOMSG_LENGTH];
        header[2..4].copy_from_slice(&65534u16.to_ne_bytes()); // ARPHRD_NONE, as tun has
        header[8..12].copy_from_slice(&IFF_NOARP.to_ne_bytes());
        assert!(!parse_link(&header).unwrap().does_arp);
    }

    #[test]
    fn a_route_gives_destination_gateway_interface_source_metric_and_table() {
        let mut header = [0u8; RTMSG_LENGTH];
        header[0] = AF_INET;
        header[1] = 24;
        header[4] = 254;
        header[7] = RTN_UNICAST;
        let message = body(
            &header,
            &[
                attribute(RTA_TABLE, &254u32.to_ne_bytes()),
                attribute(RTA_DST, &[198, 51, 100, 0]),
                attribute(RTA_GATEWAY, &[192, 0, 2, 1]),
                attribute(RTA_OIF, &7u32.to_ne_bytes()),
                attribute(RTA_PREFSRC, &[192, 0, 2, 201]),
                attribute(RTA_PRIORITY, &600u32.to_ne_bytes()),
            ],
        );
        assert_eq!(
            parse_route(&message),
            Some(Route {
                kind: RouteKind::Unicast,
                destination: Network::new(Ipv4Addr::new(198, 51, 100, 0), 24),
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                interface_index: Some(7),
                source: Some(Ipv4Addr::new(192, 0, 2, 201)),
                priority: 600,
                table: MAIN_TABLE,
            })
        );
    }

    #[test]
    fn a_default_route_has_no_destination_attribute() {
        let mut header = [0u8; RTMSG_LENGTH];
        header[4] = 254;
        header[7] = RTN_UNICAST;
        let message = body(&header, &[attribute(RTA_GATEWAY, &[203, 0, 113, 1])]);
        let route = parse_route(&message).unwrap();
        assert_eq!(route.destination, Network::new(Ipv4Addr::UNSPECIFIED, 0));
        assert_eq!(route.gateway, Some(Ipv4Addr::new(203, 0, 113, 1)));
    }
}
