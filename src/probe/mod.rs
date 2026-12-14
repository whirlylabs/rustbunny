//! What rustbunny sends and hears back, shared by discovery and the port scan: the kinds of
//! probes, how a host answers them, telling this run's answers from all other packets
//! (`matcher`), and the raw sockets they travel over (`prober`).

pub mod matcher;
pub mod prober;

use std::fmt;

/// A packet that asks a host for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Probe {
    Echo,
    Timestamp,
    /// SYN-ACK if the port is open, RST if it is closed.
    Syn(u16),
    /// An ACK that belongs to no connection: RST from open and closed ports alike, and
    /// through filters that let replies of established connections in.
    Ack(u16),
    /// "Port unreachable" if the port is closed.
    Udp(u16),
}

impl fmt::Display for Probe {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Probe::Echo => write!(formatter, "ICMP echo"),
            Probe::Timestamp => write!(formatter, "ICMP timestamp"),
            Probe::Syn(port) => write!(formatter, "SYN to port {port}"),
            Probe::Ack(port) => write!(formatter, "ACK to port {port}"),
            Probe::Udp(port) => write!(formatter, "UDP to port {port}"),
        }
    }
}

/// How a host answered a probe other than UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    SynAck { port: u16 },
    /// A RST to a SYN: the port is closed, but the host is there.
    Reset { port: u16 },
    /// A RST to an ACK that belongs to no connection.
    ResetToAck { port: u16 },
    EchoReply,
    TimestampReply,
}

impl Answer {
    /// "SYN-ACK", without the port: the probe names it.
    pub fn kind(self) -> &'static str {
        match self {
            Answer::SynAck { .. } => "SYN-ACK",
            Answer::Reset { .. } | Answer::ResetToAck { .. } => "RST",
            Answer::EchoReply => "echo reply",
            Answer::TimestampReply => "timestamp reply",
        }
    }

    /// The probe this is the answer to.
    pub fn probe(self) -> Probe {
        match self {
            Answer::SynAck { port } | Answer::Reset { port } => Probe::Syn(port),
            Answer::ResetToAck { port } => Probe::Ack(port),
            Answer::EchoReply => Probe::Echo,
            Answer::TimestampReply => Probe::Timestamp,
        }
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::SynAck { port } => write!(formatter, "SYN-ACK from port {port}"),
            Answer::Reset { port } => write!(formatter, "RST from port {port}"),
            Answer::ResetToAck { port } => write!(formatter, "RST to ACK on port {port}"),
            Answer::EchoReply => write!(formatter, "echo reply"),
            Answer::TimestampReply => write!(formatter, "timestamp reply"),
        }
    }
}

/// How good a probe answered this way is as a trigger; lower is better. The classes are
/// PortBunny's.
pub type Quality = u8;

/// A RST costs the host nothing; a SYN-ACK leaves a half-open connection on it and makes
/// our kernel answer with a RST; ICMP is often rate-limited.
pub fn quality(answer: Answer) -> Quality {
    match answer {
        Answer::Reset { .. } | Answer::ResetToAck { .. } => 0,
        Answer::SynAck { .. } => 1,
        Answer::EchoReply | Answer::TimestampReply => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_names_the_probe_it_answers() {
        assert_eq!(Answer::SynAck { port: 22 }.probe(), Probe::Syn(22));
        assert_eq!(Answer::Reset { port: 23 }.probe(), Probe::Syn(23));
        assert_eq!(Answer::ResetToAck { port: 80 }.probe(), Probe::Ack(80));
        assert_eq!(Answer::EchoReply.probe(), Probe::Echo);
        assert_eq!(Answer::TimestampReply.probe(), Probe::Timestamp);
    }
}
