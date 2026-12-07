//! The DNS server (BIND9) as madmind keeps it (`dns_apply`, `dns_check`,
//! `dns_status`).
//!
//! The caller sends the whole desired configuration: global options, the
//! zones and their records. madmind writes `named.conf.options`,
//! `named.conf.local` and one file per master zone from these typed values
//! (nothing the caller sends becomes a directive or a record of its own
//! choosing), checks them with `named-checkconf` / `named-checkzone` before
//! they replace the files named reads, then starts, reloads or stops named.
//! `dns_check` runs the same checks and changes nothing.

use std::net::{IpAddr, Ipv4Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_ZONES: usize = 1000;
pub const MAX_RECORDS: usize = 20_000;
pub const MAX_SERVERS: usize = 16;
/// Longest TXT value (split into 255-byte strings when written).
pub const MAX_TXT: usize = 4000;
/// Largest TTL BIND takes (RFC 2181: 2^31 - 1).
pub const MAX_TTL: u32 = 2_147_483_647;

/// One label of a host name: letters, digits, '-' and '_', 1 to 63, not
/// starting with '-'.
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A zone name (`lab.local`, `10.in-addr.arpa`): labels joined by '.',
/// no trailing dot, at most 253. It is also a file name (`db.<zone>`).
pub fn valid_zone_name(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(label)
}

/// A host name a record points to (`mail.example.com`, absolute or not).
pub fn valid_host(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253 && s.split('.').all(label)
}

/// A record owner: `@`, or labels (the first may be the `*` wildcard),
/// absolute with a trailing dot or relative to the zone.
pub fn valid_owner(s: &str) -> bool {
    if s == "@" {
        return true;
    }
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253 && s.split('.').enumerate().all(|(i, l)| (i == 0 && l == "*") || label(l))
}

/// An element of `allow-query`: a keyword, an address or a network,
/// optionally negated with '!'.
pub fn valid_acl(s: &str) -> bool {
    let s = s.strip_prefix('!').unwrap_or(s);
    if matches!(s, "any" | "none" | "localhost" | "localnets") {
        return true;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let Ok(ip) = addr.parse::<IpAddr>() else { return false };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.is_none_or(|p| p.parse::<u8>().is_ok_and(|n| n <= max) && !p.starts_with('+'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Recursion; forwarders tried first when there are any (`forward first`).
    Recursive,
    /// Every query not answered locally goes to the forwarders (`forward only`).
    ForwardOnly,
    /// Local zones only, no recursion.
    NonRecursive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsOptions {
    pub mode: DnsMode,
    /// IPv4 addresses to listen on (127.0.0.1 is added); empty = all.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub listen: Vec<Ipv4Addr>,
    /// `allow-query` elements (keywords, addresses, networks).
    pub allow_query: Vec<String>,
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub forwarders: Vec<IpAddr>,
    #[serde(default)]
    pub dnssec_validation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum DnsRecordType {
    A,
    AAAA,
    CNAME,
    MX,
    TXT,
    SRV,
    NS,
    PTR,
}

impl DnsRecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::AAAA => "AAAA",
            Self::CNAME => "CNAME",
            Self::MX => "MX",
            Self::TXT => "TXT",
            Self::SRV => "SRV",
            Self::NS => "NS",
            Self::PTR => "PTR",
        }
    }
}

/// A record of a master zone. `value`: an IPv4 (A) or IPv6 (AAAA) address,
/// a text (TXT), else a host name. MX and SRV use `priority` (default 10),
/// SRV also `weight` and `port` (default 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: DnsRecordType,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl DnsRecord {
    pub fn check(&self) -> Result<(), String> {
        let what = || format!("record {} {}", self.name, self.rtype.as_str());
        if !valid_owner(&self.name) {
            return Err(format!("{}: invalid name", what()));
        }
        if self.ttl.is_some_and(|t| t > MAX_TTL) {
            return Err(format!("{}: TTL too large", what()));
        }
        let v = self.value.as_str();
        let ok = match self.rtype {
            DnsRecordType::A => v.parse::<std::net::Ipv4Addr>().is_ok(),
            DnsRecordType::AAAA => v.parse::<std::net::Ipv6Addr>().is_ok(),
            DnsRecordType::TXT => !v.is_empty() && v.len() <= MAX_TXT && !v.chars().any(char::is_control),
            _ => valid_host(v),
        };
        if ok { Ok(()) } else { Err(format!("{}: invalid value", what())) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsZoneKind {
    /// Served from its records.
    Master,
    /// Queries for it go to `servers`.
    Forward,
    /// The zone's name servers are taken from `servers`.
    Stub,
}

fn default_ttl() -> u32 {
    3600
}
fn default_refresh() -> u32 {
    3600
}
fn default_retry() -> u32 {
    600
}
fn default_expire() -> u32 {
    604_800
}
fn default_minimum() -> u32 {
    86_400
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsZone {
    pub name: String,
    pub kind: DnsZoneKind,
    #[serde(default = "default_ttl")]
    pub ttl_default: u32,
    #[serde(default = "default_refresh")]
    pub soa_refresh: u32,
    #[serde(default = "default_retry")]
    pub soa_retry: u32,
    #[serde(default = "default_expire")]
    pub soa_expire: u32,
    #[serde(default = "default_minimum")]
    pub soa_minimum: u32,
    /// Forward and stub zones: the servers.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub servers: Vec<IpAddr>,
    /// Master zones: the records.
    #[serde(default)]
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsApply {
    /// named runs (started, reloaded on a change) or is stopped.
    pub running: bool,
    /// Restart named even when nothing changed (a running one only).
    #[serde(default)]
    pub restart: bool,
    pub options: DnsOptions,
    #[serde(default)]
    pub zones: Vec<DnsZone>,
}

impl DnsApply {
    pub fn check(&self) -> Result<(), String> {
        let o = &self.options;
        if o.listen.len() > 64 || o.forwarders.len() > MAX_SERVERS {
            return Err("too many listen addresses or forwarders".into());
        }
        if o.allow_query.is_empty() || o.allow_query.len() > 64 {
            return Err("allow_query: 1 to 64 elements".into());
        }
        if let Some(a) = o.allow_query.iter().find(|a| !valid_acl(a)) {
            return Err(format!("allow_query: invalid element {a:?}"));
        }
        if self.zones.len() > MAX_ZONES {
            return Err(format!("more than {MAX_ZONES} zones"));
        }
        let mut names = std::collections::HashSet::new();
        let mut records = 0usize;
        for z in &self.zones {
            if !valid_zone_name(&z.name) {
                return Err(format!("invalid zone name {:?}", z.name));
            }
            if !names.insert(z.name.to_ascii_lowercase()) {
                return Err(format!("zone {} twice", z.name));
            }
            let times = [z.ttl_default, z.soa_refresh, z.soa_retry, z.soa_expire, z.soa_minimum];
            if times.iter().any(|t| *t > MAX_TTL) {
                return Err(format!("zone {}: TTL or SOA timer too large", z.name));
            }
            match z.kind {
                DnsZoneKind::Master if !z.servers.is_empty() => {
                    return Err(format!("zone {}: servers on a master zone", z.name));
                }
                DnsZoneKind::Forward | DnsZoneKind::Stub if z.servers.is_empty() || !z.records.is_empty() => {
                    return Err(format!("zone {}: servers and no records needed", z.name));
                }
                _ => {}
            }
            if z.servers.len() > MAX_SERVERS {
                return Err(format!("zone {}: too many servers", z.name));
            }
            records += z.records.len();
            for r in &z.records {
                r.check().map_err(|e| format!("zone {}: {e}", z.name))?;
            }
        }
        if records > MAX_RECORDS {
            return Err(format!("more than {MAX_RECORDS} records"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsApplyReply {
    /// Files written or removed.
    pub changed: Vec<String>,
    pub started: bool,
    pub reloaded: bool,
    pub restarted: bool,
    pub stopped: bool,
    /// Why the configuration was refused (checks) or not brought in line
    /// (named did not take it: the previous files are back).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsCheckReply {
    /// What named-checkconf / named-checkzone refused; empty = valid.
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsStatusReply {
    /// named.service is active.
    pub active: bool,
    /// systemd's state of named.service (active, inactive, failed, ...).
    pub state: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_zone_name("lab.local") && valid_zone_name("10.in-addr.arpa"));
        for bad in ["", "a..b", "-a.b", "a.b.", "a/b", "a b", "a\nb", "\"x"] {
            assert!(!valid_zone_name(bad), "{bad:?}");
        }
        assert!(valid_owner("@") && valid_owner("*.app") && valid_owner("_sip._tcp") && valid_owner("www.lab.local."));
        assert!(!valid_owner("a.*") && !valid_owner("a b") && !valid_owner("$INCLUDE"));
        assert!(valid_host("mail.example.com.") && !valid_host("mail;x"));
        for ok in ["any", "localnets", "10.0.0.0/8", "!192.168.1.5", "2001:db8::/32"] {
            assert!(valid_acl(ok), "{ok}");
        }
        for bad in ["10.0.0.0/33", "anything", "1.2.3.4/+8", "10.0.0.0/8; }"] {
            assert!(!valid_acl(bad), "{bad}");
        }
    }

    #[test]
    fn records_and_zones() {
        let rec = |t, v: &str| DnsRecord {
            name: "www".into(),
            rtype: t,
            value: v.into(),
            ttl: None,
            priority: None,
            weight: None,
            port: None,
        };
        assert!(rec(DnsRecordType::A, "10.0.0.1").check().is_ok());
        assert!(rec(DnsRecordType::A, "fd00::1").check().is_err());
        assert!(rec(DnsRecordType::TXT, "v=spf1 \"x\" -all").check().is_ok());
        assert!(rec(DnsRecordType::TXT, "a\nb IN A 1.2.3.4").check().is_err());
        assert!(rec(DnsRecordType::CNAME, "host.example.com.").check().is_ok());
        assert!(rec(DnsRecordType::MX, "mail example").check().is_err());

        let opts = DnsOptions {
            mode: DnsMode::Recursive,
            listen: vec![],
            allow_query: vec!["localnets".into()],
            forwarders: vec![],
            dnssec_validation: false,
        };
        let zone = |name: &str, kind| DnsZone {
            name: name.into(),
            kind,
            ttl_default: 3600,
            soa_refresh: 3600,
            soa_retry: 600,
            soa_expire: 604_800,
            soa_minimum: 86_400,
            servers: vec![],
            records: vec![],
        };
        let mut a = DnsApply {
            running: true,
            restart: false,
            options: opts,
            zones: vec![zone("lab.local", DnsZoneKind::Master)],
        };
        assert!(a.check().is_ok());
        a.zones.push(zone("LAB.local", DnsZoneKind::Master));
        assert!(a.check().is_err());
        a.zones.pop();
        a.zones.push(zone("corp", DnsZoneKind::Forward));
        assert!(a.check().is_err(), "a forward zone needs servers");
        a.zones[1].servers.push("10.0.0.53".parse().unwrap_or_else(|e| panic!("{e}")));
        assert!(a.check().is_ok());
        a.options.allow_query = vec!["any; }; include \"/x\"".into()];
        assert!(a.check().is_err());
    }
}
