//! Firewall ruleset: the typed intermediate representation (IR) the MADMIN
//! backend produces and madmind compiles to nftables (`madmind-nft`).
//!
//! The backend decides what the rules mean (built-in rules, port forward
//! companions, policy NAT, address objects); madmind trusts none of the
//! values. Every name, address, interface, port and text is checked when the
//! JSON is read, so a value that survives deserialization can be written into
//! an nft script as it is: nothing in it can close a quote, start a new
//! statement or name something outside the `madmin` table.
//!
//! ```json
//! {"sets": [{"name": "ao_1a2b3c4d", "elements": ["10.0.0.0/24"]}],
//!  "chains": [{"name": "input", "hook": "input", "rules": [
//!     {"saddr": {"set": "ao_1a2b3c4d"}, "proto": "tcp", "dport": ["22"],
//!      "counter": true, "comment": "ID_...", "action": {"type": "accept"}}]}]}
//! ```

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// Most chains, sets and rules in one ruleset: far above any real
/// configuration, low enough that a hostile document cannot exhaust memory
/// in the compiler.
pub const MAX_CHAINS: usize = 4096;
pub const MAX_SETS: usize = 4096;
pub const MAX_RULES: usize = 100_000;
pub const MAX_ELEMENTS: usize = 1_000_000;
/// Most devices of the flowtable.
pub const MAX_FLOW_DEVICES: usize = 256;
/// NFLOG group of the blocked packets log, read by madmind (`nflog`).
pub const NFLOG_GROUP: u16 = 1;

/// A string type checked when read. `$check` returns whether the value is
/// acceptable; the error names the type and the value.
macro_rules! checked_string {
    ($(#[$doc:meta])* $name:ident, $pattern:literal, $check:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, String> {
                let check: fn(&str) -> bool = $check;
                if check(&value) {
                    Ok(Self(value))
                } else {
                    Err(format!(concat!("invalid ", stringify!($name), ": {:?}"), value))
                }
            }
        }

        impl FromStr for $name {
            type Err = String;
            fn from_str(value: &str) -> Result<Self, String> {
                Self::try_from(value.to_string())
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({"type": "string", "pattern": $pattern})
            }
        }
    };
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_ifname(s: &str) -> bool {
    let base = s.strip_suffix('+').unwrap_or(s);
    !base.is_empty()
        && base.len() <= 15
        && !base.starts_with('-')
        && base.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
}

fn is_text(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | ':' | '/' | '[' | ']'))
}

checked_string!(
    /// Name of a chain or a set: `[A-Za-z_][A-Za-z0-9_]{0,63}`.
    Ident,
    "^[A-Za-z_][A-Za-z0-9_]{0,63}$",
    is_ident
);

checked_string!(
    /// Interface name (at most 15 characters); a trailing `+` matches every
    /// interface with that prefix, as in iptables.
    IfName,
    "^[A-Za-z0-9._@][A-Za-z0-9._@-]{0,14}\\+?$",
    is_ifname
);

checked_string!(
    /// Rule comment: letters, digits, space and `_-.:/[]`, at most 128 bytes.
    Comment,
    "^[A-Za-z0-9 _.:/\\[\\]-]{1,128}$",
    |s| is_text(s, 128)
);

checked_string!(
    /// Log prefix: same characters as a comment, at most 64 bytes.
    LogPrefix,
    "^[A-Za-z0-9 _.:/\\[\\]-]{1,64}$",
    |s| is_text(s, 64)
);

impl IfName {
    /// The name as nft matches it (`eth+` becomes `eth*`).
    pub fn nft_pattern(&self) -> String {
        match self.0.strip_suffix('+') {
            Some(prefix) => format!("{prefix}*"),
            None => self.0.clone(),
        }
    }
}

/// An IPv4 address, network or range: `10.0.0.1`, `10.0.0.0/24`,
/// `10.0.0.1-10.0.0.9`. A network keeps only its prefix bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AddrElem {
    Host(Ipv4Addr),
    Net(Ipv4Addr, u8),
    Range(Ipv4Addr, Ipv4Addr),
}

impl FromStr for AddrElem {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid IPv4 address, network or range: {s:?}");
        if let Some((a, b)) = s.split_once('-') {
            let (a, b) = (a.parse::<Ipv4Addr>().map_err(|_| bad())?, b.parse::<Ipv4Addr>().map_err(|_| bad())?);
            if u32::from(a) > u32::from(b) {
                return Err(bad());
            }
            return Ok(if a == b { Self::Host(a) } else { Self::Range(a, b) });
        }
        if let Some((a, len)) = s.split_once('/') {
            let a = a.parse::<Ipv4Addr>().map_err(|_| bad())?;
            // Digits only, no leading zero: "8", "24", never "+8" or "08"
            if len.is_empty()
                || len.len() > 2
                || !len.bytes().all(|b| b.is_ascii_digit())
                || (len.len() == 2 && len.starts_with('0'))
            {
                return Err(bad());
            }
            let len: u8 = len.parse().map_err(|_| bad())?;
            if len > 32 {
                return Err(bad());
            }
            if len == 32 {
                return Ok(Self::Host(a));
            }
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            return Ok(Self::Net(Ipv4Addr::from(u32::from(a) & mask), len));
        }
        s.parse::<Ipv4Addr>().map(Self::Host).map_err(|_| bad())
    }
}

impl TryFrom<String> for AddrElem {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<AddrElem> for String {
    fn from(v: AddrElem) -> String {
        v.to_string()
    }
}

impl fmt::Display for AddrElem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(a) => write!(f, "{a}"),
            Self::Net(a, len) => write!(f, "{a}/{len}"),
            Self::Range(a, b) => write!(f, "{a}-{b}"),
        }
    }
}

impl JsonSchema for AddrElem {
    fn schema_name() -> Cow<'static, str> {
        "AddrElem".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "string", "description": "IPv4 address, a.b.c.d/len or a.b.c.d-e.f.g.h"})
    }
}

/// A port or a port range `low-high` (1-65535, low < high).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

impl FromStr for PortRange {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid port or port range: {s:?}");
        let parse = |p: &str| -> Result<u16, String> {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            match p.parse::<u16>() {
                Ok(0) | Err(_) => Err(bad()),
                Ok(n) => Ok(n),
            }
        };
        match s.split_once('-') {
            Some((a, b)) => {
                let (low, high) = (parse(a)?, parse(b)?);
                if low >= high {
                    return Err(bad());
                }
                Ok(Self { low, high })
            }
            None => {
                let p = parse(s)?;
                Ok(Self { low: p, high: p })
            }
        }
    }
}

impl TryFrom<String> for PortRange {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<PortRange> for String {
    fn from(v: PortRange) -> String {
        v.to_string()
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.low == self.high { write!(f, "{}", self.low) } else { write!(f, "{}-{}", self.low, self.high) }
    }
}

impl JsonSchema for PortRange {
    fn schema_name() -> Cow<'static, str> {
        "PortRange".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "string", "pattern": "^[0-9]{1,5}(-[0-9]{1,5})?$"})
    }
}

/// Transport protocol: `tcp`, `udp`, `icmp` or an IP protocol number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Number(u8),
}

impl Proto {
    pub fn has_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

impl FromStr for Proto {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" => Ok(Self::Icmp),
            n if !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()) => match n.parse::<u8>() {
                Ok(6) => Ok(Self::Tcp),
                Ok(17) => Ok(Self::Udp),
                Ok(1) => Ok(Self::Icmp),
                Ok(v) => Ok(Self::Number(v)),
                Err(_) => Err(format!("invalid protocol: {s:?}")),
            },
            _ => Err(format!("invalid protocol: {s:?}")),
        }
    }
}

impl TryFrom<String> for Proto {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Proto> for String {
    fn from(v: Proto) -> String {
        v.to_string()
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::Icmp => f.write_str("icmp"),
            Self::Number(n) => write!(f, "{n}"),
        }
    }
}

impl JsonSchema for Proto {
    fn schema_name() -> Cow<'static, str> {
        "Proto".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "string", "pattern": "^(tcp|udp|icmp|[0-9]{1,3})$"})
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CtState {
    New,
    Established,
    Related,
    Invalid,
    Untracked,
}

impl fmt::Display for CtState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::New => "new",
            Self::Established => "established",
            Self::Related => "related",
            Self::Invalid => "invalid",
            Self::Untracked => "untracked",
        })
    }
}

/// Conntrack mark match: `ct mark & mask == value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    pub value: u32,
    pub mask: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Per {
    Second,
    Minute,
    Hour,
    Day,
}

impl fmt::Display for Per {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        })
    }
}

/// Rate limit: at most `rate` packets per `per`, bursts of `burst`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub rate: u32,
    pub per: Per,
    #[serde(default)]
    pub burst: Option<u32>,
}

/// Source or destination: an address/network/range or a named set, optionally negated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddrMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<Ident>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<AddrElem>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RejectWith {
    TcpReset,
    NetUnreachable,
    HostUnreachable,
    PortUnreachable,
    ProtUnreachable,
    NetProhibited,
    HostProhibited,
    AdminProhibited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Emerg,
    Alert,
    Crit,
    Err,
    Warn,
    Notice,
    Info,
    Debug,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Emerg => "emerg",
            Self::Alert => "alert",
            Self::Crit => "crit",
            Self::Err => "err",
            Self::Warn => "warn",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        })
    }
}

/// What a rule does when it matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Accept,
    Drop,
    Return,
    Reject {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        with: Option<RejectWith>,
    },
    /// Continue in a regular chain of the ruleset.
    Jump {
        chain: Ident,
    },
    /// Not terminal: the packet goes on to the next rule. With `group`
    /// the packet goes to that NFLOG group (madmind reads group
    /// `NFLOG_GROUP`: the blocked packets log) instead of the kernel log.
    Log {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<LogPrefix>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        level: Option<LogLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<u16>,
    },
    /// Destination NAT to `addr` (and `port`, which needs a tcp/udp match).
    Dnat {
        addr: Ipv4Addr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<PortRange>,
    },
    /// Destination NAT to this machine.
    Redirect {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<PortRange>,
    },
    /// Source NAT to `addr`, or over `addr`..`to` (`persistent`: a client
    /// keeps the same address).
    Snat {
        addr: Ipv4Addr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<Ipv4Addr>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        persistent: bool,
    },
    /// Source NAT one to one onto a network (host bits kept).
    Netmap {
        net: AddrElem,
    },
    Masquerade {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<PortRange>,
    },
    /// `ct mark = (ct mark & !mask) ^ value`; not terminal.
    SetCtMark {
        value: u32,
        mask: u32,
    },
}

/// One rule: every match present must hold, then the action runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<IfName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oif: Option<IfName>,
    /// Every interface but `iif` (needs `iif`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub iif_not: bool,
    /// Every interface but `oif` (needs `oif`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oif_not: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saddr: Option<AddrMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daddr: Option<AddrMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<Proto>,
    /// Destination ports (needs `proto` tcp or udp). Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dport: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ct_state: Vec<CtState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_mark: Option<Mark>,
    /// The destination is an address of this machine.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub daddr_local: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Limit>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub counter: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<Comment>,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Hook {
    /// filter, to this machine.
    Input,
    /// filter, through this machine.
    Forward,
    /// nat, destination NAT.
    Prerouting,
    /// nat, source NAT.
    Postrouting,
}

impl Hook {
    pub fn is_nat(self) -> bool {
        matches!(self, Self::Prerouting | Self::Postrouting)
    }
}

/// A chain: a base chain on `hook`, or a regular chain reached by `jump`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub name: Ident,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<Hook>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A set of IPv4 addresses, networks and ranges (overlaps are merged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddrSet {
    pub name: Ident,
    #[serde(default)]
    pub elements: Vec<AddrElem>,
}

/// The fast path: forwarded TCP and UDP connections between these devices,
/// once established, are moved to an nft flowtable and their packets skip
/// the chains (the decision was taken on their first packets). Connections
/// that IPsec encrypts or decrypts stay on the normal path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Flowtable {
    /// Concrete device names (no `+` pattern); none: no fast path.
    #[serde(default)]
    pub devices: Vec<IfName>,
}

/// Names the compiler gives its own chains (madmind-nft `IPV6_CHAIN`).
pub const RESERVED_NAMES: &[&str] = &["ipv6_input"];

/// The whole MADMIN ruleset (table `inet madmin`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ruleset {
    #[serde(default)]
    pub sets: Vec<AddrSet>,
    #[serde(default)]
    pub chains: Vec<Chain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flowtable: Option<Flowtable>,
}

/// Why a ruleset was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesetError(pub String);

impl fmt::Display for RulesetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RulesetError {}

impl Ruleset {
    /// Checks what the types alone cannot: sizes, unique names, one base
    /// chain per hook, every jump and set reference resolves, jumps form no
    /// loop, matches and actions fit together and the hook of their chain.
    pub fn check(&self) -> Result<(), RulesetError> {
        let err = |m: String| Err(RulesetError(m));
        if self.chains.len() > MAX_CHAINS || self.sets.len() > MAX_SETS {
            return err("too many chains or sets".into());
        }
        if self.chains.iter().map(|c| c.rules.len()).sum::<usize>() > MAX_RULES {
            return err("too many rules".into());
        }
        if self.sets.iter().map(|s| s.elements.len()).sum::<usize>() > MAX_ELEMENTS {
            return err("too many set elements".into());
        }
        if let Some(ft) = &self.flowtable {
            if ft.devices.len() > MAX_FLOW_DEVICES {
                return err("too many flowtable devices".into());
            }
            let mut seen = HashSet::new();
            for dev in &ft.devices {
                if dev.as_str().ends_with('+') {
                    return err(format!("flowtable device {dev}: a pattern, not a device"));
                }
                if !seen.insert(dev.as_str()) {
                    return err(format!("flowtable device {dev} twice"));
                }
            }
            if !ft.devices.is_empty() && !self.chains.iter().any(|c| c.hook == Some(Hook::Forward)) {
                return err("a flowtable needs a forward base chain".into());
            }
        }
        let mut sets = HashSet::new();
        for set in &self.sets {
            if !sets.insert(set.name.as_str()) {
                return err(format!("set {} defined twice", set.name));
            }
        }
        let mut names = self.chains.iter().map(|c| c.name.as_str()).chain(self.sets.iter().map(|s| s.name.as_str()));
        if let Some(name) = names.find(|n| RESERVED_NAMES.contains(n)) {
            return err(format!("name {name} is reserved"));
        }
        let mut chains: HashMap<&str, &Chain> = HashMap::new();
        let mut hooks = HashSet::new();
        for chain in &self.chains {
            if sets.contains(chain.name.as_str()) || chains.insert(chain.name.as_str(), chain).is_some() {
                return err(format!("name {} used twice", chain.name));
            }
            if let Some(hook) = chain.hook
                && !hooks.insert(hook)
            {
                return err(format!("two base chains on hook {hook:?}"));
            }
        }
        // Which hook reaches each chain (breadth first from the base chains,
        // each chain visited once). A chain reached from a filter and a nat
        // hook is refused: NAT and filter actions cannot share it.
        let mut reached: HashMap<&str, Hook> = HashMap::new();
        let mut queue: Vec<&Chain> = Vec::new();
        for chain in self.chains.iter() {
            if let Some(hook) = chain.hook {
                reached.insert(chain.name.as_str(), hook);
                queue.push(chain);
            }
        }
        while let Some(current) = queue.pop() {
            let hook = reached.get(current.name.as_str()).copied().unwrap_or(Hook::Input);
            for rule in &current.rules {
                check_rule(rule, hook, &sets).map_err(|m| RulesetError(format!("chain {}: {m}", current.name)))?;
                let Action::Jump { chain: target } = &rule.action else { continue };
                let Some(next) = chains.get(target.as_str()) else {
                    return err(format!("chain {}: jump to unknown chain {target}", current.name));
                };
                if next.hook.is_some() {
                    return err(format!("chain {}: jump to base chain {target}", current.name));
                }
                match reached.get(target.as_str()) {
                    Some(prev) if prev.is_nat() != hook.is_nat() => {
                        return err(format!("chain {target} reached from filter and nat hooks"));
                    }
                    Some(_) => {}
                    None => {
                        reached.insert(target.as_str(), hook);
                        queue.push(next);
                    }
                }
            }
        }
        // Every chain is checked against the hook that reaches it: one that
        // no hook reaches would be loaded unchecked
        if let Some(lost) = self.chains.iter().find(|c| !reached.contains_key(c.name.as_str())) {
            return err(format!("chain {} is not reached from any hook", lost.name));
        }
        // No jump loop: depth first with colours over the jump graph
        let edges: HashMap<&str, Vec<&str>> = self
            .chains
            .iter()
            .map(|c| {
                let targets = c
                    .rules
                    .iter()
                    .filter_map(|r| match &r.action {
                        Action::Jump { chain } => Some(chain.as_str()),
                        _ => None,
                    })
                    .collect();
                (c.name.as_str(), targets)
            })
            .collect();
        for (from, targets) in &edges {
            for target in targets {
                match chains.get(target) {
                    None => return err(format!("chain {from}: jump to unknown chain {target}")),
                    Some(c) if c.hook.is_some() => return err(format!("chain {from}: jump to base chain {target}")),
                    Some(_) => {}
                }
            }
        }
        let mut done: HashSet<&str> = HashSet::new();
        for &start in edges.keys() {
            if done.contains(start) {
                continue;
            }
            let mut on_path: HashSet<&str> = HashSet::from([start]);
            let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
            while let Some((node, idx)) = stack.pop() {
                let targets = edges.get(node).map_or(&[][..], |v| v.as_slice());
                if let Some(&next) = targets.get(idx) {
                    stack.push((node, idx + 1));
                    if on_path.contains(next) {
                        return err(format!("jump loop through chain {next}"));
                    }
                    if !done.contains(next) {
                        on_path.insert(next);
                        stack.push((next, 0));
                    }
                } else {
                    on_path.remove(node);
                    done.insert(node);
                }
            }
        }
        Ok(())
    }
}

fn check_rule(rule: &Rule, hook: Hook, sets: &HashSet<&str>) -> Result<(), String> {
    for (side, m) in [("saddr", &rule.saddr), ("daddr", &rule.daddr)] {
        if let Some(m) = m {
            match (&m.set, &m.addr) {
                (Some(set), None) if !sets.contains(set.as_str()) => return Err(format!("{side}: unknown set {set}")),
                (Some(_), None) | (None, Some(_)) => {}
                _ => return Err(format!("{side}: give exactly one of set, addr")),
            }
        }
    }
    let ports_ok = rule.proto.is_some_and(Proto::has_ports);
    if !rule.dport.is_empty() && !ports_ok {
        return Err("dport needs proto tcp or udp".into());
    }
    if rule.dport.len() > 64 {
        return Err("too many ports".into());
    }
    match &rule.action {
        Action::Dnat { port: Some(_), .. }
        | Action::Redirect { port: Some(_) }
        | Action::Masquerade { port: Some(_) }
            if !ports_ok =>
        {
            return Err("a NAT port needs proto tcp or udp".into());
        }
        Action::Reject { with: Some(RejectWith::TcpReset) } if rule.proto != Some(Proto::Tcp) => {
            return Err("reject with tcp reset needs proto tcp".into());
        }
        Action::Snat { addr, to: Some(to), .. } if u32::from(*addr) > u32::from(*to) => {
            return Err("snat range: first address after the last".into());
        }
        Action::Netmap { net: AddrElem::Host(_) | AddrElem::Range(..) } => {
            return Err("netmap needs a network".into());
        }
        Action::Log { level: Some(_), group: Some(_), .. } => {
            return Err("log: a level or a group, not both".into());
        }
        _ => {}
    }
    let action_hook_ok = match &rule.action {
        Action::Dnat { .. } | Action::Redirect { .. } => hook == Hook::Prerouting,
        Action::Snat { .. } | Action::Netmap { .. } | Action::Masquerade { .. } => hook == Hook::Postrouting,
        Action::Reject { .. } => !hook.is_nat(),
        _ => true,
    };
    if !action_hook_ok {
        return Err(format!("action {:?} not allowed on hook {hook:?}", rule.action));
    }
    if rule.iif_not && rule.iif.is_none() {
        return Err("iif_not without iif".into());
    }
    if rule.oif_not && rule.oif.is_none() {
        return Err("oif_not without oif".into());
    }
    if rule.iif.is_some() && hook == Hook::Postrouting {
        return Err("iif not available in postrouting".into());
    }
    if rule.oif.is_some() && matches!(hook, Hook::Prerouting | Hook::Input) {
        return Err("oif not available in prerouting/input".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Result<Rule, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn checked_strings() {
        assert!(Ident::from_str("ao_1a2b").is_ok());
        for bad in ["", "1abc", "a-b", "a b", "a\"b", &"x".repeat(65)] {
            assert!(Ident::from_str(bad).is_err(), "{bad:?}");
        }
        assert!(IfName::from_str("eth0").is_ok());
        assert!(IfName::from_str("wg+").is_ok());
        assert_eq!(IfName::from_str("wg+").map(|i| i.nft_pattern()), Ok("wg*".into()));
        for bad in ["", "+", "-eth0", "eth0\"", "a b", "0123456789abcdef", "eth*"] {
            assert!(IfName::from_str(bad).is_err(), "{bad:?}");
        }
        assert!(Comment::from_str("ID_0a1b-2c [FW]").is_ok());
        for bad in ["", "a\"b", "a\nb", "a;b", "a{b}", "a\\b", &"x".repeat(129)] {
            assert!(Comment::from_str(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn addresses() {
        assert_eq!("10.0.0.5/24".parse(), Ok(AddrElem::Net(Ipv4Addr::new(10, 0, 0, 0), 24)));
        assert_eq!("10.0.0.5/32".parse(), Ok(AddrElem::Host(Ipv4Addr::new(10, 0, 0, 5))));
        assert_eq!("0.0.0.0/0".parse::<AddrElem>().map(|a| a.to_string()), Ok("0.0.0.0/0".into()));
        assert_eq!("10.0.0.1-10.0.0.1".parse(), Ok(AddrElem::Host(Ipv4Addr::new(10, 0, 0, 1))));
        for bad in ["", "10.0.0", "10.0.0.1/33", "10.0.0.1/+8", "10.0.0.9-10.0.0.1", "::1", "10.0.0.1 ", "a"] {
            assert!(bad.parse::<AddrElem>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ports_and_protocols() {
        assert_eq!("22".parse(), Ok(PortRange { low: 22, high: 22 }));
        assert_eq!("1000-2000".parse(), Ok(PortRange { low: 1000, high: 2000 }));
        for bad in ["0", "65536", "2000-1000", "22-22", "", "+1", "1:2"] {
            assert!(bad.parse::<PortRange>().is_err(), "{bad:?}");
        }
        assert_eq!("6".parse(), Ok(Proto::Tcp));
        assert_eq!("47".parse(), Ok(Proto::Number(47)));
        assert!("256".parse::<Proto>().is_err());
        assert!("all".parse::<Proto>().is_err());
    }

    #[test]
    fn unknown_fields_refused() {
        assert!(rule(r#"{"action":{"type":"accept"}}"#).is_ok());
        assert!(rule(r#"{"action":{"type":"accept"},"bogus":1}"#).is_err());
        assert!(rule(r#"{"action":{"type":"exec"}}"#).is_err());
        assert!(rule(r#"{"iif":"eth0; drop","action":{"type":"accept"}}"#).is_err());
    }

    fn ruleset(json: &str) -> Ruleset {
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {json}"))
    }

    #[test]
    fn reserved_names_refused() {
        for json in [
            r#"{"chains":[{"name":"ipv6_input","hook":"input"}]}"#,
            r#"{"chains":[{"name":"input","hook":"input"},{"name":"ipv6_input"}]}"#,
            r#"{"sets":[{"name":"ipv6_input"}],"chains":[{"name":"input","hook":"input"}]}"#,
        ] {
            assert!(ruleset(json).check().is_err(), "{json}");
        }
    }

    #[test]
    fn structure_checks() {
        let ok = ruleset(
            r#"{"sets":[{"name":"s","elements":["10.0.0.0/8"]}],"chains":[
            {"name":"input","hook":"input","rules":[{"saddr":{"set":"s"},"action":{"type":"jump","chain":"sub"}}]},
            {"name":"sub","rules":[{"action":{"type":"accept"}}]}]}"#,
        );
        assert_eq!(ok.check(), Ok(()));
        let fast = ruleset(r#"{"chains":[{"name":"f","hook":"forward"}],"flowtable":{"devices":["eth0","eth1"]}}"#);
        assert_eq!(fast.check(), Ok(()));
        for bad in [
            r#"{"chains":[{"name":"a","hook":"input"},{"name":"b","hook":"input"}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"action":{"type":"jump","chain":"x"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"saddr":{"set":"x"},"action":{"type":"accept"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"action":{"type":"jump","chain":"b"}}]},
                {"name":"b","rules":[{"action":{"type":"jump","chain":"c"}}]},
                {"name":"c","rules":[{"action":{"type":"jump","chain":"b"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"action":{"type":"masquerade"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"dport":["22"],"action":{"type":"accept"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"prerouting","rules":[{"action":{"type":"dnat","addr":"10.0.0.1","port":"80"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input","rules":[{"saddr":{"set":"s","addr":"10.0.0.1"},"action":{"type":"accept"}}]}],
               "sets":[{"name":"s"}]}"#,
            r#"{"chains":[{"name":"a","hook":"postrouting","rules":[{"iif":"eth0","action":{"type":"masquerade"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"postrouting","rules":[{"oif_not":true,"action":{"type":"masquerade"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"forward","rules":[{"iif_not":true,"action":{"type":"accept"}}]}]}"#,
            r#"{"chains":[{"name":"a","hook":"input"},{"name":"lost","rules":[{"action":{"type":"masquerade"}}]}]}"#,
            r#"{"chains":[{"name":"f","hook":"forward"}],"flowtable":{"devices":["eth+"]}}"#,
            r#"{"chains":[{"name":"f","hook":"forward"}],"flowtable":{"devices":["eth0","eth0"]}}"#,
            r#"{"chains":[{"name":"i","hook":"input"}],"flowtable":{"devices":["eth0"]}}"#,
        ] {
            assert!(ruleset(bad).check().is_err(), "{bad}");
        }
    }
}
