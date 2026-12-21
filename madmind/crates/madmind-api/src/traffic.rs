//! Traffic log (MADMIN 2.30.0): one record per connection, written when the
//! kernel forgets it (conntrack DESTROY event), FortiGate style.
//!
//! Only connections marked by a rule that asks for it are kept: such a rule
//! sets `ct mark` bits [`MARK_MASK`] to its traffic id (1..=65535) on the
//! first packet, so the record names the rule that let the connection in.
//! madmind keeps the records in a ring buffer numbered from 1 at each start;
//! the backend reads them with a cursor, as it reads the events.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::events::EventsRead as TrafficRead;

/// Records kept in memory; older ones are dropped (`lost` tells the reader).
pub const RING_SIZE: usize = 50_000;
/// The `ct mark` bits that carry a rule's traffic id (policy NAT uses
/// 0x00ff0000).
pub const MARK_MASK: u32 = 0x0000_ffff;

/// The traffic id in a connection's mark, when there is one.
pub fn traffic_id(mark: u32) -> Option<u16> {
    let id = (mark & MARK_MASK) as u16;
    (id != 0).then_some(id)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrafficRecord {
    /// Position since this start of madmind, from 1.
    pub seq: u64,
    /// When it started and ended, Unix time in milliseconds (start only
    /// with nf_conntrack_timestamp on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    pub end: u64,
    /// The rule's traffic id (from the mark).
    pub rule: u16,
    /// IP protocol number.
    pub proto: u8,
    /// As the client sent it.
    pub src: String,
    pub dst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// Source NAT: the address (and port) the connection left with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snat_port: Option<u16>,
    /// Destination NAT: where it really went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnat_port: Option<u16>,
    /// Client to server and back (with nf_conntrack_acct on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_out: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    /// Answered at all, and went the fast path (flowtable).
    pub replied: bool,
    pub offloaded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrafficReadReply {
    /// This start of madmind (keep it with `next`).
    pub boot: String,
    pub records: Vec<TrafficRecord>,
    /// The cursor for the next read (the last `seq` returned, or `after`).
    pub next: u64,
    /// Records dropped from the ring before they were read.
    pub lost: u64,
    /// Events the kernel could not hand to madmind (socket full), since
    /// this start.
    #[serde(default)]
    pub kernel_lost: u64,
    /// nf_conntrack_acct and nf_conntrack_timestamp are on (bytes, start).
    #[serde(default)]
    pub accounting: bool,
    #[serde(default)]
    pub timestamps: bool,
    /// Why madmind cannot listen, when it cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert_eq!(traffic_id(0), None);
        assert_eq!(traffic_id(0x0001_0000), None, "a policy NAT mark alone");
        assert_eq!(traffic_id(0x0001_0007), Some(7));
        assert_eq!(traffic_id(0xffff), Some(65535));
    }
}
