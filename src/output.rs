//! How findings are written to standard output.

use std::net::Ipv4Addr;

/// How each open port is written: one line per port, in either form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// "HOST:PORT", the form naabu prints and httpx and nuclei read.
    HostPort,
    /// One JSON object per line, as naabu's -json writes it: {"ip":"ADDRESS","port":PORT},
    /// with "host":"NAME" first when the address was given by a host name.
    JsonLines,
}

/// The line for one open port of `address`. `name` is the host name the address was given
/// by, or None when it was given as an address. Host names hold only letters, digits,
/// hyphens and dots, so they need no escaping in JSON.
pub fn open_port(format: Format, address: Ipv4Addr, name: Option<&str>, port: u16) -> String {
    match (format, name) {
        (Format::HostPort, None) => format!("{address}:{port}"),
        (Format::HostPort, Some(name)) => format!("{name}:{port}"),
        (Format::JsonLines, None) => format!("{{\"ip\":\"{address}\",\"port\":{port}}}"),
        (Format::JsonLines, Some(name)) => {
            format!("{{\"host\":\"{name}\",\"ip\":\"{address}\",\"port\":{port}}}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    #[test]
    fn an_open_port_is_the_host_and_the_port_joined_by_a_colon() {
        assert_eq!(open_port(Format::HostPort, ADDRESS, None, 22), "192.0.2.7:22");
        assert_eq!(open_port(Format::HostPort, ADDRESS, Some("www.example.com"), 443), "www.example.com:443");
    }

    #[test]
    fn as_json_an_open_port_has_the_fields_naabu_writes() {
        assert_eq!(open_port(Format::JsonLines, ADDRESS, None, 22), r#"{"ip":"192.0.2.7","port":22}"#);
        assert_eq!(
            open_port(Format::JsonLines, ADDRESS, Some("www.example.com"), 443),
            r#"{"host":"www.example.com","ip":"192.0.2.7","port":443}"#
        );
    }
}
