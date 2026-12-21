//! Packet capture for troubleshooting: tcpdump run by madmind in a transient
//! unit, its lines read with a cursor, the pcap in pieces.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::IfName;

pub const DURATION_MAX: u32 = 600;
pub const PACKETS_MAX: u32 = 100_000;
pub const SNAPLEN_MAX: u32 = 262_144;
/// The pcap stops growing here: the capture ends.
pub const PCAP_MAX: u64 = 50 << 20;
/// Captures running at once.
pub const RUNNING_MAX: usize = 3;
/// Longest filter: what the backend composes plus a free expression.
pub const FILTER_MAX: usize = 1024;
/// Most bytes of a pcap in one reply.
pub const PIECE_MAX: u32 = 1 << 20;

/// A BPF expression: tcpdump gets it as one argument, after `--`.
fn check_filter(f: &str) -> Result<(), String> {
    let ok = f.len() <= FILTER_MAX && f.bytes().all(|b| b.is_ascii_alphanumeric() || b" .:/()!&|<>=[]-".contains(&b));
    if ok { Ok(()) } else { Err("filter: characters not allowed".into()) }
}

fn check_interface(i: &IfName) -> Result<(), String> {
    let s = i.as_str();
    if s.contains(['+', '/']) || s.starts_with('-') { Err(format!("interface {s:?}: not a name")) } else { Ok(()) }
}

/// Compile a filter (`tcpdump -d`), capturing nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureCheck {
    /// An interface, or `any`.
    pub interface: IfName,
    pub filter: String,
}

impl CaptureCheck {
    pub fn check(&self) -> Result<(), String> {
        check_interface(&self.interface)?;
        check_filter(&self.filter)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureStart {
    pub interface: IfName,
    #[serde(default)]
    pub filter: String,
    /// Seconds.
    pub duration: u32,
    pub packets: u32,
    /// Bytes kept of each packet; 0 = all of them.
    #[serde(default)]
    pub snaplen: u32,
    /// Print the MAC addresses (`-e`).
    #[serde(default)]
    pub link_level: bool,
    #[serde(default)]
    pub verbose: bool,
}

impl CaptureStart {
    pub fn check(&self) -> Result<(), String> {
        check_interface(&self.interface)?;
        check_filter(&self.filter)?;
        if !(1..=DURATION_MAX).contains(&self.duration) {
            return Err(format!("duration: from 1 to {DURATION_MAX} seconds"));
        }
        if !(1..=PACKETS_MAX).contains(&self.packets) {
            return Err(format!("packets: from 1 to {PACKETS_MAX}"));
        }
        if self.snaplen != 0 && !(64..=SNAPLEN_MAX).contains(&self.snaplen) {
            return Err(format!("snaplen: 0, or from 64 to {SNAPLEN_MAX}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureId {
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureRead {
    pub id: u64,
    /// Lines already read (`next` of the previous reply).
    pub after: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureEnd {
    /// All the packets asked for.
    Count,
    Duration,
    /// The pcap reached its largest size.
    Size,
    /// `capture_stop`.
    Stopped,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureReadReply {
    pub lines: Vec<String>,
    pub next: u64,
    /// Lines no longer kept when they were asked for.
    pub lost: u64,
    /// Packets printed so far, and the size of the pcap.
    pub packets: u64,
    pub bytes: u64,
    /// Set once the capture has ended and every line was read.
    pub end: Option<CaptureEnd>,
    pub error: Option<String>,
}

/// A piece of the pcap of an ended capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureFetch {
    pub id: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureFetchReply {
    /// Base64; empty at the end of the file.
    pub data: String,
    pub size: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values() {
        let check = |v: serde_json::Value| {
            serde_json::from_value::<CaptureStart>(v).map_err(|e| e.to_string()).and_then(|c| c.check())
        };
        assert_eq!(check(json!({"interface": "any", "duration": 60, "packets": 100})), Ok(()));
        assert_eq!(
            check(json!({"interface": "wg0", "filter": "tcp and (port 443) and not (src net 127.0.0.0/8)",
                         "duration": 600, "packets": 1, "snaplen": 96})),
            Ok(())
        );
        for bad in [
            json!({"interface": "-w", "duration": 60, "packets": 100}),
            json!({"interface": "any", "filter": "tcp; rm", "duration": 60, "packets": 100}),
            json!({"interface": "any", "filter": "a\\b", "duration": 60, "packets": 100}),
            json!({"interface": "any", "duration": 0, "packets": 100}),
            json!({"interface": "any", "duration": 60, "packets": 100, "snaplen": 10}),
            json!({"interface": "any", "duration": 60, "packets": 100, "file": "/x.pcap"}),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }
}
