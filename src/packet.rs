//! Building the packets rustbunny sends and parsing the ones it receives. Parsing takes
//! untrusted bytes from the network: every parser checks lengths and returns None for
//! anything it doesn't understand.

use std::fmt;
use std::net::Ipv4Addr;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

pub const ETHERTYPE_ARP: u16 = 0x0806;

const TCP_HEADER_LENGTH: usize = 20;
const TCP_WINDOW: u16 = 1024;
const ECHO_REPLY: u8 = 0;
const DESTINATION_UNREACHABLE: u8 = 3;
const ECHO_REQUEST: u8 = 8;
const TIMESTAMP_REQUEST: u8 = 13;
const TIMESTAMP_REPLY: u8 = 14;
const ARP_LENGTH: usize = 28;
const ARP_HARDWARE_ETHERNET: u16 = 1;
const ARP_PROTOCOL_IPV4: u16 = 0x0800;
pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

/// An Ethernet (MAC) address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);

    /// None unless the value has exactly six bytes.
    pub fn from_bytes(value: &[u8]) -> Option<Mac> {
        <[u8; 6]>::try_from(value).ok().map(Mac)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, f] = self.0;
        write!(formatter, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
    }
}

/// A received IPv4 packet: where it came from, and what it carries.
pub struct Ipv4Packet<'a> {
    pub source: Ipv4Addr,
    pub protocol: u8,
    pub payload: &'a [u8],
}

/// The fields of a received TCP segment that tell what it answers.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpSegment {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
}

/// The header fields of a TCP segment rustbunny sends; the rest are fixed.
pub struct OutgoingTcp {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
}

/// The identifier and sequence number of an ICMP echo or timestamp reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpReply {
    pub identifier: u16,
    pub sequence: u16,
}

/// What an ICMP error says about the packet that caused it: the start of that packet,
/// which the error quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quoted {
    pub destination: Ipv4Addr,
    pub protocol: u8,
    /// For TCP and UDP; for other protocols, the first four bytes after the IP header.
    pub source_port: u16,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icmp {
    EchoReply(IcmpReply),
    TimestampReply(IcmpReply),
    Unreachable { code: u8, quoted: Quoted },
}

/// An ARP message for IPv4 over Ethernet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    pub operation: u16,
    pub sender_mac: Mac,
    pub sender: Ipv4Addr,
    pub target: Ipv4Addr,
}

/// A TCP segment without options or data, checksum included. The kernel adds the IP header.
pub fn tcp(source: Ipv4Addr, destination: Ipv4Addr, header: &OutgoingTcp) -> Vec<u8> {
    let mut segment = vec![0u8; TCP_HEADER_LENGTH];
    segment[0..2].copy_from_slice(&header.source_port.to_be_bytes());
    segment[2..4].copy_from_slice(&header.destination_port.to_be_bytes());
    segment[4..8].copy_from_slice(&header.sequence.to_be_bytes());
    segment[8..12].copy_from_slice(&header.acknowledgement.to_be_bytes());
    segment[12] = ((TCP_HEADER_LENGTH / 4) as u8) << 4;
    segment[13] = header.flags;
    segment[14..16].copy_from_slice(&TCP_WINDOW.to_be_bytes());
    let pseudo_header = tcp_pseudo_header(source, destination, segment.len());
    let checksum = internet_checksum(&[&pseudo_header, &segment]);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

/// An ICMP echo request without payload, checksum included.
pub fn echo_request(identifier: u16, sequence: u16) -> Vec<u8> {
    icmp_query(ECHO_REQUEST, identifier, sequence, &[])
}

/// An ICMP timestamp request, checksum included; its three timestamps are zero.
pub fn timestamp_request(identifier: u16, sequence: u16) -> Vec<u8> {
    icmp_query(TIMESTAMP_REQUEST, identifier, sequence, &[0; 12])
}

/// An ARP request asking who has `target`, for a packet socket that adds the Ethernet header.
pub fn arp_request(our_mac: Mac, our_address: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut message = Vec::with_capacity(ARP_LENGTH);
    message.extend(ARP_HARDWARE_ETHERNET.to_be_bytes());
    message.extend(ARP_PROTOCOL_IPV4.to_be_bytes());
    message.push(6);
    message.push(4);
    message.extend(ARP_REQUEST.to_be_bytes());
    message.extend(our_mac.0);
    message.extend(our_address.octets());
    message.extend([0u8; 6]);
    message.extend(target.octets());
    message
}

pub fn parse_ipv4(data: &[u8]) -> Option<Ipv4Packet<'_>> {
    let first = *data.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header_length = usize::from(first & 0x0f) * 4;
    let total_length = usize::from(u16::from_be_bytes([*data.get(2)?, *data.get(3)?]));
    if header_length < 20 || total_length < header_length || data.len() < total_length {
        return None;
    }
    let source = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    Some(Ipv4Packet { source, protocol: data[9], payload: &data[header_length..total_length] })
}

pub fn parse_tcp(data: &[u8]) -> Option<TcpSegment> {
    if data.len() < TCP_HEADER_LENGTH {
        return None;
    }
    Some(TcpSegment {
        source_port: u16::from_be_bytes([data[0], data[1]]),
        destination_port: u16::from_be_bytes([data[2], data[3]]),
        sequence: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        acknowledgement: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        flags: data[13],
    })
}

/// Echo and timestamp replies, and "destination unreachable" errors; None for the rest.
pub fn parse_icmp(data: &[u8]) -> Option<Icmp> {
    let (kind, code) = (*data.first()?, *data.get(1)?);
    match kind {
        ECHO_REPLY if code == 0 => Some(Icmp::EchoReply(parse_icmp_reply(data)?)),
        TIMESTAMP_REPLY if code == 0 => Some(Icmp::TimestampReply(parse_icmp_reply(data)?)),
        DESTINATION_UNREACHABLE => Some(Icmp::Unreachable { code, quoted: parse_quoted(data.get(8..)?)? }),
        _ => None,
    }
}

/// ARP for IPv4 over Ethernet, without the Ethernet header.
pub fn parse_arp(data: &[u8]) -> Option<Arp> {
    let data = data.get(..ARP_LENGTH)?;
    let hardware = u16::from_be_bytes([data[0], data[1]]);
    let protocol = u16::from_be_bytes([data[2], data[3]]);
    if hardware != ARP_HARDWARE_ETHERNET || protocol != ARP_PROTOCOL_IPV4 || data[4] != 6 || data[5] != 4 {
        return None;
    }
    Some(Arp {
        operation: u16::from_be_bytes([data[6], data[7]]),
        sender_mac: Mac::from_bytes(&data[8..14])?,
        sender: Ipv4Addr::new(data[14], data[15], data[16], data[17]),
        target: Ipv4Addr::new(data[24], data[25], data[26], data[27]),
    })
}

fn icmp_query(kind: u8, identifier: u16, sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, 0, 0, 0];
    message.extend(identifier.to_be_bytes());
    message.extend(sequence.to_be_bytes());
    message.extend(body);
    let checksum = internet_checksum(&[&message]);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}

fn parse_icmp_reply(data: &[u8]) -> Option<IcmpReply> {
    let header = data.get(..8)?;
    Some(IcmpReply {
        identifier: u16::from_be_bytes([header[4], header[5]]),
        sequence: u16::from_be_bytes([header[6], header[7]]),
    })
}

/// The quoted IP header and the first bytes after it. The quote is cut off, so its total
/// length field doesn't match what is there, and parse_ipv4 can't be used.
fn parse_quoted(data: &[u8]) -> Option<Quoted> {
    let first = *data.first()?;
    let header_length = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header_length < 20 {
        return None;
    }
    let header = data.get(..header_length)?;
    let ports = data.get(header_length..header_length + 4)?;
    Some(Quoted {
        destination: Ipv4Addr::new(header[16], header[17], header[18], header[19]),
        protocol: header[9],
        source_port: u16::from_be_bytes([ports[0], ports[1]]),
        destination_port: u16::from_be_bytes([ports[2], ports[3]]),
    })
}

/// The pseudo header TCP's checksum covers: addresses, protocol and segment length.
fn tcp_pseudo_header(source: Ipv4Addr, destination: Ipv4Addr, length: usize) -> Vec<u8> {
    let mut header = Vec::with_capacity(12);
    header.extend(source.octets());
    header.extend(destination.octets());
    header.push(0);
    header.push(TCP);
    header.extend((length as u16).to_be_bytes());
    header
}

/// RFC 1071: the ones' complement of the ones' complement sum of 16-bit words.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let bytes = parts.concat();
    let mut sum: u32 = 0;
    for pair in bytes.chunks(2) {
        let low = pair.get(1).copied().unwrap_or(0);
        sum += u32::from(u16::from_be_bytes([pair[0], low]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 10);
    const THERE: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 20);

    #[test]
    fn a_segment_carries_its_fields_and_a_valid_checksum() {
        let header = OutgoingTcp {
            source_port: 40000,
            destination_port: 443,
            sequence: 0xdead_beef,
            acknowledgement: 0x1234_5678,
            flags: ACK,
        };
        let segment = tcp(HERE, THERE, &header);
        assert_eq!(
            parse_tcp(&segment).unwrap(),
            TcpSegment {
                source_port: 40000,
                destination_port: 443,
                sequence: 0xdead_beef,
                acknowledgement: 0x1234_5678,
                flags: ACK
            }
        );
        // Summed with its own checksum, a valid segment sums to zero.
        assert_eq!(internet_checksum(&[&tcp_pseudo_header(HERE, THERE, segment.len()), &segment]), 0);
    }

    #[test]
    fn echo_and_timestamp_requests_have_valid_checksums() {
        let echo = echo_request(0x1234, 7);
        assert_eq!(&echo[..2], &[ECHO_REQUEST, 0]);
        assert_eq!(internet_checksum(&[&echo]), 0);
        let timestamp = timestamp_request(0x1234, 7);
        assert_eq!((timestamp[0], timestamp.len()), (TIMESTAMP_REQUEST, 20));
        assert_eq!(internet_checksum(&[&timestamp]), 0);
    }

    #[test]
    fn an_odd_length_is_padded_with_a_zero() {
        assert_eq!(internet_checksum(&[&[0x01]]), !0x0100);
    }

    #[test]
    fn an_ipv4_packet_gives_its_source_protocol_and_payload() {
        let mut packet = vec![0x45, 0, 0, 24, 0, 0, 0, 0, 64, TCP, 0, 0, 10, 99, 0, 20, 10, 99, 0, 10];
        packet.extend([1, 2, 3, 4]);
        packet.extend([9, 9]); // padding after the packet's length
        let parsed = parse_ipv4(&packet).unwrap();
        assert_eq!((parsed.source, parsed.protocol, parsed.payload), (THERE, TCP, &[1, 2, 3, 4][..]));
    }

    #[test]
    fn short_or_malformed_packets_are_refused() {
        assert!(parse_ipv4(&[]).is_none());
        assert!(parse_ipv4(&[0x45, 0, 0, 40]).is_none());
        let mut ipv6 = vec![0x65, 0, 0, 20];
        ipv6.resize(20, 0);
        assert!(parse_ipv4(&ipv6).is_none());
        let mut short_header = vec![0x44, 0, 0, 20];
        short_header.resize(20, 0);
        assert!(parse_ipv4(&short_header).is_none());
        assert!(parse_tcp(&[0; 19]).is_none());
        assert!(parse_icmp(&[ECHO_REPLY, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(parse_icmp(&echo_request(1, 1)).is_none());
        assert!(parse_icmp(&[DESTINATION_UNREACHABLE, 3, 0, 0, 0, 0, 0, 0, 0x45]).is_none());
        assert!(parse_arp(&[0; 27]).is_none());
    }

    #[test]
    fn echo_and_timestamp_replies_give_identifier_and_sequence() {
        let reply = IcmpReply { identifier: 0x1234, sequence: 7 };
        assert_eq!(parse_icmp(&[ECHO_REPLY, 0, 0, 0, 0x12, 0x34, 0, 7]), Some(Icmp::EchoReply(reply)));
        let mut timestamp = timestamp_request(0x1234, 7);
        timestamp[0] = TIMESTAMP_REPLY;
        assert_eq!(parse_icmp(&timestamp), Some(Icmp::TimestampReply(reply)));
    }

    #[test]
    fn an_unreachable_error_gives_what_it_quotes() {
        let mut error = vec![DESTINATION_UNREACHABLE, 3, 0, 0, 0, 0, 0, 0];
        error.extend([0x45, 0, 0, 28, 0, 0, 0, 0, 64, UDP, 0, 0, 10, 99, 0, 10, 10, 99, 0, 20]);
        error.extend([0x9c, 0x40, 0x9c, 0xc9, 0, 8, 0, 0]);
        assert_eq!(
            parse_icmp(&error),
            Some(Icmp::Unreachable {
                code: 3,
                quoted: Quoted { destination: THERE, protocol: UDP, source_port: 40000, destination_port: 40137 }
            })
        );
    }

    #[test]
    fn an_arp_request_parses_back() {
        let mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
        let request = arp_request(mac, HERE, THERE);
        assert_eq!(request.len(), ARP_LENGTH);
        assert_eq!(
            parse_arp(&request),
            Some(Arp { operation: ARP_REQUEST, sender_mac: mac, sender: HERE, target: THERE })
        );
        let mut ipv6 = request.clone();
        ipv6[2..4].copy_from_slice(&0x86ddu16.to_be_bytes());
        assert!(parse_arp(&ipv6).is_none());
    }

    #[test]
    fn a_mac_is_written_in_hex_pairs() {
        assert_eq!(Mac([0x02, 0, 0, 0x0a, 0xb0, 0xff]).to_string(), "02:00:00:0a:b0:ff");
        assert_eq!(Mac::from_bytes(&[1, 2, 3]), None);
    }
}
