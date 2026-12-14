//! This machine's network state, read from the kernel: interfaces, addresses, routes,
//! neighbours, connections, and the route to a given target.

pub mod kernel;
pub mod netlink;
pub mod route;
