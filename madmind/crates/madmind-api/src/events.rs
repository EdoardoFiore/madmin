//! Events madmind records (MADMIN 2.28.0): what it did on its own (a
//! firewall repaired or rolled back, charon or Kea brought back) and what it
//! sees change (interfaces, VPN peers and clients, IPsec SAs, DHCP leases).
//!
//! madmind keeps them in a ring buffer in memory, numbered from 1 at each
//! start (`boot` names the start); the backend reads them with a cursor and
//! stores them. madmind has no access to the database.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Events kept in memory; older ones are dropped (`lost` tells the reader).
pub const RING_SIZE: usize = 5_000;
/// Most events one read returns, and the default.
pub const READ_MAX: u32 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EventLevel {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EventCategory {
    /// madmind, the firewall, the network.
    System,
    /// A service of a module (VPN, DHCP, DNS, reverse proxy).
    Module,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// Position since this start of madmind, from 1.
    pub seq: u64,
    /// Unix time in milliseconds.
    pub ts: u64,
    pub category: EventCategory,
    /// The module the event belongs to (`wireguard`, `openvpn`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub level: EventLevel,
    /// What happened, dotted (`firewall.repaired`, `openvpn.client_connected`).
    pub kind: String,
    /// What it happened to (an interface, an instance, a connection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// One line in English (syslog); the UI renders `kind` with `data`.
    pub message: String,
    #[serde(default)]
    pub data: BTreeMap<String, String>,
}

/// The events after a cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventsRead {
    /// The `boot` of the reader's cursor: another one (madmind restarted)
    /// reads from the first event kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// The last `seq` read (0: from the start).
    #[serde(default)]
    pub after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
}

impl EventsRead {
    pub fn check(&self) -> Result<(), String> {
        if let Some(b) = &self.boot
            && (b.is_empty() || b.len() > 32 || !b.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("invalid boot".into());
        }
        if self.max.is_some_and(|m| m == 0 || m > READ_MAX) {
            return Err(format!("max: 1-{READ_MAX}"));
        }
        Ok(())
    }

    pub fn limit(&self) -> usize {
        self.max.unwrap_or(READ_MAX) as usize
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventsReadReply {
    /// This start of madmind (keep it with `next`).
    pub boot: String,
    pub events: Vec<Event>,
    /// The cursor for the next read (the last `seq` returned, or `after`).
    pub next: u64,
    /// Events dropped from the ring before they were read.
    pub lost: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_checked() {
        assert!(EventsRead::default().check().is_ok());
        assert!(EventsRead { boot: Some("00ff".into()), after: 3, max: Some(10) }.check().is_ok());
        for bad in [
            EventsRead { boot: Some(String::new()), ..Default::default() },
            EventsRead { boot: Some("zz".into()), ..Default::default() },
            EventsRead { max: Some(0), ..Default::default() },
            EventsRead { max: Some(READ_MAX + 1), ..Default::default() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        assert!(serde_json::from_str::<EventsRead>(r#"{"after":1,"x":2}"#).is_err());
    }
}
