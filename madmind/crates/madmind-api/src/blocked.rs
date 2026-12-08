//! Packets the firewall blocked (MADMIN 2.29.0).
//!
//! A DROP/REJECT rule with logging, and the implicit drops of input and
//! forward when asked, are preceded by a rule `log prefix "MB <key> " group
//! NFLOG_GROUP` with its own rate limit (so the limit never makes the drop
//! conditional). madmind reads the group over netlink (NFLOG), keeps the
//! packets in a ring buffer numbered from 1 at each start and the backend
//! reads them with a cursor, as it reads the events.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::events::EventsRead as BlockedRead;

/// Packets kept in memory; older ones are dropped (`lost` tells the reader).
pub const RING_SIZE: usize = 20_000;

/// The start of the prefix of a blocked-packet log rule; the key follows
/// (`ID_<rule id>`, `input`, `forward`), then a space.
pub const PREFIX: &str = "MB ";

/// The key of a log prefix: `MB ID_7 ` → `ID_7`. None: not ours.
pub fn key_of(prefix: &str) -> Option<&str> {
    let key = prefix.strip_prefix(PREFIX)?.trim_end();
    (!key.is_empty() && key.len() <= 60 && !key.contains(' ')).then_some(key)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlockedPacket {
    /// Position since this start of madmind, from 1.
    pub seq: u64,
    /// Unix time in milliseconds.
    pub ts: u64,
    /// The rule that blocked it: `ID_<rule id>`, `input`, `forward`.
    pub rule: String,
    /// Incoming and outgoing interface names (outgoing only when forwarded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oif: Option<String>,
    /// 4 or 6.
    pub family: u8,
    /// IP protocol number (6 tcp, 17 udp, 1 icmp, 58 icmpv6).
    pub proto: u8,
    pub src: String,
    pub dst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dport: Option<u16>,
    /// TCP flags as letters (`S`, `SA`, `FA`, `R`...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    /// Length of the IP packet in bytes.
    pub len: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlockedReadReply {
    /// This start of madmind (keep it with `next`).
    pub boot: String,
    pub packets: Vec<BlockedPacket>,
    /// The cursor for the next read (the last `seq` returned, or `after`).
    pub next: u64,
    /// Packets dropped from the ring before they were read.
    pub lost: u64,
    /// Packets the kernel could not hand to madmind (socket full), since
    /// this start.
    #[serde(default)]
    pub kernel_lost: u64,
    /// Why madmind cannot read the group, when it cannot (the log rules
    /// still load; no packet arrives).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(key_of("MB ID_7 "), Some("ID_7"));
        assert_eq!(key_of("MB input "), Some("input"));
        for bad in ["MB ", "XX ID_7 ", "MB a b ", "ID_7"] {
            assert_eq!(key_of(bad), None, "{bad}");
        }
    }
}
