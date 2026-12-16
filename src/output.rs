//! How findings are written to standard output.

use std::net::Ipv4Addr;

/// How each open port is written: one line per port, in either form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// "HOST:PORT", the form naabu prints and httpx and nuclei read.
    HostPort,
    /// One JSON object per line, as naabu's -json writes it: {"ip":"HOST","port":PORT}.
    JsonLines,
}

/// The line for one open port.
pub fn open_port(format: Format, address: Ipv4Addr, port: u16) -> String {
    match format {
        Format::HostPort => format!("{address}:{port}"),
        Format::JsonLines => format!("{{\"ip\":\"{address}\",\"port\":{port}}}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    #[test]
    fn an_open_port_is_the_host_and_the_port_joined_by_a_colon() {
        assert_eq!(open_port(Format::HostPort, ADDRESS, 22), "192.0.2.7:22");
    }

    #[test]
    fn as_json_an_open_port_has_the_fields_naabu_writes() {
        assert_eq!(open_port(Format::JsonLines, ADDRESS, 22), r#"{"ip":"192.0.2.7","port":22}"#);
    }
}
