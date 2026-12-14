//! Requests to the kernel over netlink, and the messages and attributes it answers with.
//! A message is a header (length u32, type u16, flags u16, sequence u32, port ID u32) and a
//! body. Most bodies are a fixed struct followed by attributes (length u16, type u16, value,
//! padded to 4 bytes). Numbers are in host byte order, addresses in network byte order.

use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::time::Duration;

pub const NETLINK_ROUTE: i32 = 0;

const AF_NETLINK: i32 = 16;
const HEADER_LENGTH: usize = 16;
const ATTRIBUTE_HEADER_LENGTH: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
/// Nested attributes and those in network byte order carry flags in the type's top two bits.
const ATTRIBUTE_TYPE_MASK: u16 = 0x3fff;
const EIO: i32 = 5;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);
/// Larger than any datagram of a dump.
const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: u16,
    pub sequence: u32,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribute<'a> {
    pub kind: u16,
    pub value: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Entry,
    /// The end of a dump.
    Done,
    Acknowledged,
    Failed(i32),
}

pub struct Netlink {
    socket: Socket,
    sequence: u32,
}

impl Netlink {
    pub fn open(protocol: i32) -> io::Result<Netlink> {
        let socket = Socket::new(Domain::from(AF_NETLINK), Type::RAW, Some(Protocol::from(protocol)))?;
        socket.set_read_timeout(Some(ANSWER_TIMEOUT))?;
        Ok(Netlink { socket, sequence: 0 })
    }

    /// Sends a request and returns its one answer.
    pub fn ask(&mut self, kind: u16, body: &[u8]) -> io::Result<Message> {
        let sequence = self.send(kind, NLM_F_REQUEST, body)?;
        loop {
            for message in self.receive(sequence)? {
                match status(&message) {
                    Status::Entry => return Ok(message),
                    Status::Failed(errno) => return Err(io::Error::from_raw_os_error(errno)),
                    Status::Done | Status::Acknowledged => {}
                }
            }
        }
    }

    /// Sends a dump request and returns all entries of the table.
    pub fn dump(&mut self, kind: u16, body: &[u8]) -> io::Result<Vec<Message>> {
        let sequence = self.send(kind, NLM_F_REQUEST | NLM_F_DUMP, body)?;
        let mut entries = Vec::new();
        loop {
            for message in self.receive(sequence)? {
                match status(&message) {
                    Status::Entry => entries.push(message),
                    Status::Done => return Ok(entries),
                    Status::Failed(errno) => return Err(io::Error::from_raw_os_error(errno)),
                    Status::Acknowledged => {}
                }
            }
        }
    }

    fn send(&mut self, kind: u16, flags: u16, body: &[u8]) -> io::Result<u32> {
        self.sequence = self.sequence.wrapping_add(1);
        self.socket.send(&encode(kind, flags, self.sequence, body))?;
        Ok(self.sequence)
    }

    /// The messages of the next datagram that answer the request with this sequence number.
    fn receive(&self, sequence: u32) -> io::Result<Vec<Message>> {
        let mut buffer = vec![0u8; BUFFER_SIZE];
        let length = (&self.socket).read(&mut buffer)?;
        let mut messages = split_messages(&buffer[..length]);
        messages.retain(|message| message.sequence == sequence);
        Ok(messages)
    }
}

fn status(message: &Message) -> Status {
    match message.kind {
        NLMSG_DONE => Status::Done,
        NLMSG_ERROR => match u32_at(&message.body, 0) {
            Some(0) => Status::Acknowledged,
            Some(negative_errno) => Status::Failed((negative_errno as i32).wrapping_neg()),
            None => Status::Failed(EIO),
        },
        _ => Status::Entry,
    }
}

fn encode(kind: u16, flags: u16, sequence: u32, body: &[u8]) -> Vec<u8> {
    let length = HEADER_LENGTH + body.len();
    let mut message = Vec::with_capacity(length);
    message.extend_from_slice(&(length as u32).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(body);
    message
}

/// The messages in a datagram; a truncated one ends the list.
fn split_messages(datagram: &[u8]) -> Vec<Message> {
    let mut messages = Vec::new();
    let mut offset = 0;
    while let (Some(length), Some(kind), Some(sequence)) =
        (u32_at(datagram, offset), u16_at(datagram, offset + 4), u32_at(datagram, offset + 8))
    {
        let length = length as usize;
        if length < HEADER_LENGTH {
            break;
        }
        let Some(body) = datagram.get(offset + HEADER_LENGTH..offset + length) else {
            break;
        };
        messages.push(Message { kind, sequence, body: body.to_vec() });
        offset += length.next_multiple_of(4);
    }
    messages
}

/// The attributes in `data`; a truncated one ends the list.
pub fn attributes(data: &[u8]) -> Vec<Attribute<'_>> {
    let mut found = Vec::new();
    let mut offset = 0;
    while let (Some(length), Some(kind)) = (u16_at(data, offset), u16_at(data, offset + 2)) {
        let length = usize::from(length);
        if length < ATTRIBUTE_HEADER_LENGTH {
            break;
        }
        let Some(value) = data.get(offset + ATTRIBUTE_HEADER_LENGTH..offset + length) else {
            break;
        };
        found.push(Attribute { kind: kind & ATTRIBUTE_TYPE_MASK, value });
        offset += length.next_multiple_of(4);
    }
    found
}

/// One encoded attribute, padded.
pub fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = ATTRIBUTE_HEADER_LENGTH + value.len();
    let mut encoded = Vec::with_capacity(length.next_multiple_of(4));
    encoded.extend_from_slice(&(length as u16).to_ne_bytes());
    encoded.extend_from_slice(&kind.to_ne_bytes());
    encoded.extend_from_slice(value);
    encoded.resize(length.next_multiple_of(4), 0);
    encoded
}

pub fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(data.get(offset..offset + 2)?.try_into().ok()?))
}

pub fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(offset..offset + 4)?.try_into().ok()?))
}

/// An IPv4 address value; None for any other length.
pub fn ipv4(value: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from)
}

/// A NUL-terminated string value.
pub fn text(value: &[u8]) -> String {
    let end = value.iter().position(|byte| *byte == 0).unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_split_with_their_padding() {
        let mut datagram = encode(24, 0, 7, &[1, 2, 3]);
        datagram.resize(datagram.len().next_multiple_of(4), 0);
        datagram.extend(encode(NLMSG_DONE, 0, 7, &[0, 0, 0, 0]));
        let messages = split_messages(&datagram);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0], Message { kind: 24, sequence: 7, body: vec![1, 2, 3] });
        assert_eq!(status(&messages[1]), Status::Done);
    }

    #[test]
    fn a_truncated_message_ends_the_list() {
        let mut datagram = encode(24, 0, 7, &[1, 2, 3, 4]);
        datagram.extend(encode(24, 0, 7, &[5, 6, 7, 8]));
        datagram.truncate(datagram.len() - 1);
        assert_eq!(split_messages(&datagram).len(), 1);
    }

    #[test]
    fn errors_carry_the_negated_errno_and_zero_is_an_acknowledgement() {
        let error = |errno: i32| Message { kind: NLMSG_ERROR, sequence: 1, body: errno.wrapping_neg().to_ne_bytes().to_vec() };
        assert_eq!(status(&error(1)), Status::Failed(1));
        assert_eq!(status(&error(0)), Status::Acknowledged);
        assert_eq!(status(&Message { kind: 16, sequence: 1, body: vec![] }), Status::Entry);
    }

    #[test]
    fn attributes_round_trip_including_nested_ones_and_flags() {
        let inner = attribute(1, b"veth\0");
        let mut data = attribute(3, b"eth0\0");
        data.extend(attribute(18 | 0x8000, &inner));
        let found = attributes(&data);
        assert_eq!(found.len(), 2);
        assert_eq!(text(found[0].value), "eth0");
        assert_eq!(found[1].kind, 18);
        assert_eq!(text(attributes(found[1].value)[0].value), "veth");
    }

    #[test]
    fn a_truncated_attribute_ends_the_list() {
        let mut data = attribute(1, &[10, 0, 0, 1]);
        data.extend(attribute(2, &[10, 0, 0, 2]));
        data.truncate(data.len() - 1);
        assert_eq!(attributes(&data).len(), 1);
    }

    #[test]
    fn values_of_the_wrong_length_are_no_address() {
        assert_eq!(ipv4(&[10, 0, 0, 1]), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(ipv4(&[10, 0, 0]), None);
    }
}
