//! The packet tracer: which rules a new connection meets, in the order the
//! kernel evaluates them, and how they decide (`firewall_trace`).
//!
//! The ruleset is the IR the caller sends (the configuration as it is, not
//! necessarily the loaded one), judged as the sessions are ([`crate::sessions`]):
//! destination NAT in prerouting, the routing decision, input or forward with
//! jumps followed (module chains included), then source NAT in postrouting.
//! What cannot be known (a rate limit, a set not in the ruleset, an interface
//! with no route) is recorded as unknown and the evaluation goes on, as if it
//! did not match.

use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::{IfName, Ruleset};
use crate::sessions::Verdict;

/// The first packet of a connection, as the user describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracePacket {
    /// IP protocol number (6 tcp, 17 udp, 1 icmp).
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dport: Option<u16>,
    /// Incoming interface; default: the route back to the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<IfName>,
    /// Outgoing interface (forwarded); default: the route to the destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oif: Option<IfName>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallTrace {
    pub ruleset: Ruleset,
    pub packet: TracePacket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepResult {
    Match,
    NoMatch,
    Unknown,
}

/// One rule the packet met.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceStep {
    /// prerouting, input, forward or postrouting.
    pub hook: String,
    pub chain: String,
    /// Position of the rule in its chain (0-based).
    pub index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// accept, drop, reject, jump, return, log, dnat, redirect, snat,
    /// masquerade, netmap or mark.
    pub action: String,
    pub result: StepResult,
}

/// A rule that rewrote or exempted the packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceNat {
    pub chain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// dnat, redirect, snat, masquerade, netmap; accept for an exemption.
    pub action: String,
    /// The new address (dnat, snat; netmap: the network).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceReply {
    /// input or forward; none for a packet this machine sends elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oif: Option<String>,
    /// Destination NAT of prerouting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnat: Option<TraceNat>,
    /// An accept in prerouting before any destination NAT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_exception: Option<TraceNat>,
    pub steps: Vec<TraceStep>,
    pub decision: Verdict,
    /// Source NAT of postrouting, for an accepted forwarded packet: a NAT
    /// action, or an accept that exempts it. None: it leaves as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snat: Option<TraceNat>,
    /// uncertain_rule, uncertain_dnat, no_topology.
    pub notes: Vec<String>,
}
