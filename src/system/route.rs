//! How a single target is reached: on one of our Layer 2 segments, where ARP finds it, or
//! behind a router or a point-to-point link such as a VPN tunnel, where only IP probes
//! reach it. The kernel decides, as for any packet: we ask it as `ip route get` does, so
//! policy rules, VPN routing tables and our own addresses count.

use crate::system::kernel::{self, Link, Route, RouteKind};
use crate::system::netlink::{Netlink, NETLINK_ROUTE};
use std::io;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Directly connected over an interface that does ARP.
    Layer2 { interface: String },
    /// Directly connected over an interface without ARP, such as a VPN tunnel.
    PointToPoint { interface: String },
    Routed { gateway: Ipv4Addr, interface: String },
    /// One of this machine's own addresses.
    Own,
    Broadcast,
    NoRoute,
}

/// Which way the kernel sends packets to a target: the interface, and the gateway unless
/// the target is on the interface's own network. Targets with the same key share the
/// path there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathKey {
    pub interface: u32,
    pub gateway: Option<Ipv4Addr>,
}

impl PathKey {
    /// None for a route without an interface.
    pub fn of(route: &Route) -> Option<PathKey> {
        let interface = route.interface_index?;
        Some(PathKey { interface, gateway: route.gateway })
    }
}

/// What the kernel's route to a target means for reaching it.
pub fn classify(route: Option<&Route>, links: &[Link]) -> Reach {
    let Some(route) = route else {
        return Reach::NoRoute;
    };
    let link = links.iter().find(|link| Some(link.index) == route.interface_index);
    let name = match link {
        Some(link) => link.name.clone(),
        None => String::from("?"),
    };
    match route.kind {
        RouteKind::Local => Reach::Own,
        RouteKind::Broadcast => Reach::Broadcast,
        RouteKind::Refused => Reach::NoRoute,
        RouteKind::Unicast => {
            if let Some(gateway) = route.gateway {
                return Reach::Routed { gateway, interface: name };
            }
            if link.is_some_and(|link| link.does_arp) {
                Reach::Layer2 { interface: name }
            } else {
                Reach::PointToPoint { interface: name }
            }
        }
    }
}

/// Asks the kernel for routes, one address at a time.
pub struct Router {
    netlink: Netlink,
    links: Vec<Link>,
}

impl Router {
    pub fn open() -> io::Result<Router> {
        let mut netlink = Netlink::open(NETLINK_ROUTE)?;
        let links = kernel::links(&mut netlink)?;
        Ok(Router { netlink, links })
    }

    pub fn reach(&mut self, target: Ipv4Addr) -> io::Result<Reach> {
        let route = self.route(target)?;
        Ok(self.classify(route.as_ref()))
    }

    /// The kernel's route to `target`; None if it has none.
    pub fn route(&mut self, target: Ipv4Addr) -> io::Result<Option<Route>> {
        kernel::route_to(&mut self.netlink, target)
    }

    pub fn classify(&self, route: Option<&Route>) -> Reach {
        classify(route, &self.links)
    }

    pub fn link(&self, index: u32) -> Option<&Link> {
        self.links.iter().find(|link| link.index == index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;

    fn links() -> Vec<Link> {
        let link = |index: u32, name: &str, does_arp: bool| Link {
            index,
            name: String::from(name),
            does_arp,
            mac: None,
        };
        vec![link(2, "wlp3s0", true), link(7, "tun0", false)]
    }

    fn route(kind: RouteKind, interface_index: u32, gateway: Option<Ipv4Addr>) -> Route {
        Route {
            kind,
            destination: Network::host(Ipv4Addr::new(10, 0, 0, 1)),
            gateway,
            interface_index: Some(interface_index),
            source: None,
            priority: 0,
            table: kernel::MAIN_TABLE,
        }
    }

    #[test]
    fn directly_connected_over_an_arp_interface_is_layer_2() {
        let reach = classify(Some(&route(RouteKind::Unicast, 2, None)), &links());
        assert_eq!(reach, Reach::Layer2 { interface: String::from("wlp3s0") });
    }

    #[test]
    fn directly_connected_over_a_tunnel_is_point_to_point() {
        let reach = classify(Some(&route(RouteKind::Unicast, 7, None)), &links());
        assert_eq!(reach, Reach::PointToPoint { interface: String::from("tun0") });
    }

    #[test]
    fn a_gateway_means_routed_even_on_an_arp_interface() {
        let gateway = Ipv4Addr::new(203, 0, 113, 1);
        let reach = classify(Some(&route(RouteKind::Unicast, 2, Some(gateway))), &links());
        assert_eq!(reach, Reach::Routed { gateway, interface: String::from("wlp3s0") });
    }

    #[test]
    fn local_broadcast_refused_and_missing_routes() {
        assert_eq!(classify(Some(&route(RouteKind::Local, 1, None)), &links()), Reach::Own);
        assert_eq!(classify(Some(&route(RouteKind::Broadcast, 2, None)), &links()), Reach::Broadcast);
        assert_eq!(classify(Some(&route(RouteKind::Refused, 2, None)), &links()), Reach::NoRoute);
        assert_eq!(classify(None, &links()), Reach::NoRoute);
    }
}
