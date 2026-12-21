//! Tracked connections (conntrack) and what the loaded firewall decides
//! about each of them.
//!
//! A connection that is already open is accepted by the `ct state
//! established` rule at the top of every chain, so a rule change only stops
//! new connections. To make it apply to open ones too, madmind evaluates each
//! connection as if its next packet were the first (NEW) against the loaded
//! ruleset, the one in the kernel, module chains included, and can delete its
//! conntrack entry: the next packet is then judged by the rules as they are.

use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::Comment;

/// Most sessions one list returns, and the default.
pub const LIST_MAX: u32 = 100_000;
pub const LIST_DEFAULT: u32 = 2_000;
/// Most sessions one close call deletes.
pub const CLOSE_MAX: usize = 5_000;
/// Most sample sessions a select returns.
pub const SAMPLES_MAX: u32 = 200;

/// One direction of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tuple {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_id: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    None,
    SynSent,
    SynRecv,
    Established,
    FinWait,
    CloseWait,
    LastAck,
    TimeWait,
    Close,
    SynSent2,
}

impl TcpState {
    pub fn from_kernel(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::None,
            1 => Self::SynSent,
            2 => Self::SynRecv,
            3 => Self::Established,
            4 => Self::FinWait,
            5 => Self::CloseWait,
            6 => Self::LastAck,
            7 => Self::TimeWait,
            8 => Self::Close,
            9 => Self::SynSent2,
            _ => return None,
        })
    }
}

/// What the loaded ruleset decides about a connection's first packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Accepted (by a rule, or by the chain policy).
    Allowed,
    /// Dropped or rejected.
    Denied,
    /// Depends on something madmind cannot know (a rate limit, an interface
    /// it cannot infer): such a connection is never closed.
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Verdict {
    pub decision: Decision,
    /// Base chain the decision is taken in (input, forward, prerouting);
    /// none when no MADMIN chain sees the packet (sent by this machine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<String>,
    /// Chain of the deciding rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Comment of the deciding rule (`ID_<uuid>` for a rule of the panel);
    /// none for the chain policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Session {
    /// Kernel id of the entry (with the tuple, what a close names).
    pub id: u32,
    /// IP protocol number.
    pub proto: u8,
    /// As the client sent it.
    pub orig: Tuple,
    /// As the answer comes back: its source differs from `orig.dst` when the
    /// connection was destination-NATed, its destination from `orig.src`
    /// when it was source-NATed.
    pub reply: Tuple,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_state: Option<TcpState>,
    pub assured: bool,
    pub seen_reply: bool,
    /// On the fast path (flowtable): its packets skip the chains.
    #[serde(default)]
    pub offloaded: bool,
    pub mark: u32,
    pub zone: u16,
    /// Seconds before the kernel forgets it.
    pub timeout: u32,
    /// Both directions, when accounting is on (nf_conntrack_acct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
}

impl Session {
    pub fn key(&self) -> SessionKey {
        SessionKey { id: self.id, proto: self.proto, orig: self.orig, zone: self.zone }
    }
}

/// What names one entry to close: the original tuple, and the kernel id so
/// that a newer connection with the same tuple is left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionKey {
    pub id: u32,
    pub proto: u8,
    pub orig: Tuple,
    #[serde(default)]
    pub zone: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionsList {
    /// At most this many (default [`LIST_DEFAULT`], at most [`LIST_MAX`]).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Add each session's verdict under the loaded ruleset.
    #[serde(default)]
    pub verdicts: bool,
    /// Only the sessions this address opened (2.30.1): whether the panel's
    /// client could still connect, before its firewall change is confirmed.
    #[serde(default)]
    pub src: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionsListReply {
    /// Sessions in the table (IPv4), or of `src` when it was given.
    pub total: u64,
    pub truncated: bool,
    pub sessions: Vec<Session>,
}

/// The sessions the loaded ruleset decides in a given way, optionally only
/// by a given rule; previewed, or closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionsSelect {
    /// Default: denied.
    #[serde(default)]
    pub decision: Option<Decision>,
    /// Only sessions this rule (by comment) decides.
    #[serde(default)]
    pub rule: Option<Comment>,
    /// Sessions from or to these addresses are counted, never closed (the
    /// panel's own client).
    #[serde(default)]
    pub protect: Vec<Ipv4Addr>,
    /// Delete the selected entries (at most [`CLOSE_MAX`]).
    #[serde(default)]
    pub close: bool,
    /// Sample sessions in the reply (default 10, at most [`SAMPLES_MAX`]).
    #[serde(default)]
    pub samples: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionsSelectReply {
    /// Sessions selected (protected ones excluded).
    pub selected: u64,
    /// Left alone: their decision depends on something unknown.
    pub uncertain: u64,
    /// Left alone: from or to a protected address.
    pub protected: u64,
    pub closed: u64,
    pub samples: Vec<Session>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionsClose {
    pub sessions: Vec<SessionKey>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionsCloseReply {
    pub closed: u64,
    /// Already gone (closed, expired, or a new connection got the tuple).
    pub gone: u64,
}
