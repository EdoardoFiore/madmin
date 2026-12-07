//! The DHCP server (Kea DHCPv4) as madmind keeps it (`dhcp_apply`,
//! `dhcp_render`, `dhcp_status`, `dhcp_leases`).
//!
//! The caller sends the whole desired configuration: the subnets with their
//! pool, options and reservations, and the global options. madmind writes
//! `kea-dhcp4.conf` from these typed values (serialized JSON: nothing the
//! caller sends becomes a parameter of its own choosing), has the running
//! server test it, then starts, reloads or stops Kea. Every option is checked
//! against the type Kea gives it, so one bad value cannot make Kea refuse
//! the whole configuration.

use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_SUBNETS: usize = 256;
pub const MAX_RESERVATIONS: usize = 4096;
pub const MAX_OPTIONS: usize = 64;
pub const MAX_SERVERS: usize = 8;
/// Longest lease time Kea takes (a signed 32-bit number of seconds).
pub const MAX_LIFETIME: u32 = 2_147_483_647;
pub const MIN_LIFETIME: u32 = 60;
/// Option data is at most 255 bytes on the wire.
pub const MAX_OPTION_DATA: usize = 255;

/// How Kea reads the data of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionKind {
    /// One or more IPv4 addresses, comma separated.
    Ipv4List,
    Ipv4,
    Bool,
    U8,
    U16,
    U32,
    I32,
    /// Text, no control character.
    Text,
    /// Domain names, comma separated.
    FqdnList,
    /// Option codes (16 bit), comma separated.
    U16List,
    /// Pairs of addresses: destination, router (option 33).
    Ipv4Pairs,
    /// `network/len - router`, comma separated (option 121).
    ClasslessRoutes,
}

/// The DHCPv4 options a caller may set (Kea's names), with their type.
/// `subnet-mask` and `dhcp-server-identifier` are Kea's own.
pub const OPTIONS: &[(&str, OptionKind)] = {
    use OptionKind::*;
    &[
        ("time-offset", I32),
        ("routers", Ipv4List),
        ("time-servers", Ipv4List),
        ("name-servers", Ipv4List),
        ("domain-name-servers", Ipv4List),
        ("log-servers", Ipv4List),
        ("cookie-servers", Ipv4List),
        ("lpr-servers", Ipv4List),
        ("impress-servers", Ipv4List),
        ("resource-location-servers", Ipv4List),
        ("boot-size", U16),
        ("merit-dump", Text),
        ("domain-name", Text),
        ("swap-server", Ipv4),
        ("root-path", Text),
        ("extensions-path", Text),
        ("ip-forwarding", Bool),
        ("non-local-source-routing", Bool),
        ("max-dgram-reassembly", U16),
        ("default-ip-ttl", U8),
        ("path-mtu-aging-timeout", U32),
        ("interface-mtu", U16),
        ("all-subnets-local", Bool),
        ("broadcast-address", Ipv4),
        ("perform-mask-discovery", Bool),
        ("mask-supplier", Bool),
        ("router-discovery", Bool),
        ("router-solicitation-address", Ipv4),
        ("static-routes", Ipv4Pairs),
        ("trailer-encapsulation", Bool),
        ("arp-cache-timeout", U32),
        ("ieee802-3-encapsulation", Bool),
        ("default-tcp-ttl", U8),
        ("tcp-keepalive-interval", U32),
        ("tcp-keepalive-garbage", Bool),
        ("nis-domain", Text),
        ("nis-servers", Ipv4List),
        ("ntp-servers", Ipv4List),
        ("netbios-name-servers", Ipv4List),
        ("netbios-dd-server", Ipv4List),
        ("netbios-node-type", U8),
        ("netbios-scope", Text),
        ("font-servers", Ipv4List),
        ("x-display-manager", Ipv4List),
        ("vendor-class-identifier", Text),
        ("tftp-server-name", Text),
        ("boot-file-name", Text),
        ("mobile-ip-home-agent", Ipv4List),
        ("smtp-server", Ipv4List),
        ("pop-server", Ipv4List),
        ("nntp-server", Ipv4List),
        ("www-server", Ipv4List),
        ("finger-server", Ipv4List),
        ("irc-server", Ipv4List),
        ("streettalk-server", Ipv4List),
        ("uap-servers", Text),
        ("pcode", Text),
        ("tcode", Text),
        ("v6-only-preferred", U32),
        ("v4-captive-portal", Text),
        ("auto-config", U8),
        ("name-service-search", U16List),
        ("domain-search", FqdnList),
        ("classless-static-route", ClasslessRoutes),
        ("sip-ua-cs-domains", FqdnList),
        ("pana-agent", Ipv4List),
        ("capwap-ac-v4", Ipv4List),
    ]
};

pub fn option_kind(name: &str) -> Option<OptionKind> {
    OPTIONS.iter().find(|(n, _)| *n == name).map(|(_, k)| *k)
}

/// One label of a host name: letters, digits, '-' and '_', 1 to 63, not
/// starting with '-'.
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A domain name (`lab.local`, a trailing dot allowed), at most 253.
pub fn valid_domain(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253 && s.split('.').all(label)
}

/// A reservation's host name: a letter or digit first, then letters,
/// digits, '.', '_' or '-', at most 63.
pub fn valid_hostname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// An interface name the kernel takes (1 to 15, no '/', no space).
pub fn valid_interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// A MAC address, `aa:bb:cc:dd:ee:ff` (lower case).
pub fn valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn items(data: &str) -> Vec<&str> {
    data.split(',').map(str::trim).collect()
}

fn ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

/// Whether `data` is what Kea expects for an option of this kind.
pub fn valid_option_data(kind: OptionKind, data: &str) -> bool {
    if data.is_empty() || data.len() > MAX_OPTION_DATA || data.chars().any(char::is_control) {
        return false;
    }
    let list = items(data);
    match kind {
        OptionKind::Ipv4List => list.len() <= 63 && list.iter().all(|i| ipv4(i)),
        OptionKind::Ipv4 => ipv4(data),
        OptionKind::Bool => matches!(data, "true" | "false"),
        OptionKind::U8 => data.parse::<u8>().is_ok() && !data.starts_with('+'),
        OptionKind::U16 => data.parse::<u16>().is_ok() && !data.starts_with('+'),
        OptionKind::U32 => data.parse::<u32>().is_ok() && !data.starts_with('+'),
        OptionKind::I32 => data.parse::<i32>().is_ok() && !data.starts_with('+'),
        // Kea splits on unescaped commas only for arrays: a comma in text is kept
        OptionKind::Text => !data.contains('\\'),
        OptionKind::FqdnList => list.iter().all(|d| valid_domain(d)),
        OptionKind::U16List => list.iter().all(|n| n.parse::<u16>().is_ok() && !n.starts_with('+')),
        OptionKind::Ipv4Pairs => list.len().is_multiple_of(2) && list.iter().all(|i| ipv4(i)),
        OptionKind::ClasslessRoutes => list.iter().all(|r| {
            let Some((net, router)) = r.split_once(" - ") else { return false };
            let Some((addr, len)) = net.trim().split_once('/') else { return false };
            ipv4(addr) && len.parse::<u8>().is_ok_and(|l| l <= 32) && !len.starts_with('+') && ipv4(router.trim())
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpOption {
    /// Kea's name of the option (one of [`OPTIONS`]).
    pub name: String,
    /// Kea's text form of the value (`10.0.0.1, 10.0.0.2`, `pxelinux.0`).
    pub data: String,
}

impl DhcpOption {
    pub fn check(&self) -> Result<(), String> {
        let kind = option_kind(&self.name).ok_or_else(|| format!("unknown option {:?}", self.name))?;
        if !valid_option_data(kind, &self.data) {
            return Err(format!("option {}: invalid value {:?}", self.name, self.data));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpReservation {
    /// `aa:bb:cc:dd:ee:ff`
    pub hw_address: String,
    #[schemars(with = "String")]
    pub ip: Ipv4Addr,
    pub hostname: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpSubnet {
    /// Kea's subnet id (1 to 4294967294): stable, leases refer to it.
    pub id: u32,
    /// The network address and prefix length (8 to 30).
    #[schemars(with = "String")]
    pub network: Ipv4Addr,
    pub prefix_len: u8,
    /// The interface the clients are on.
    pub interface: String,
    #[schemars(with = "String")]
    pub pool_start: Ipv4Addr,
    #[schemars(with = "String")]
    pub pool_end: Ipv4Addr,
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub routers: Vec<Ipv4Addr>,
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub dns_servers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    pub valid_lifetime: u32,
    pub max_valid_lifetime: u32,
    #[serde(default)]
    pub options: Vec<DhcpOption>,
    #[serde(default)]
    pub reservations: Vec<DhcpReservation>,
}

fn mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix_len)) }
}

impl DhcpSubnet {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix_len) == u32::from(self.network)
    }

    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }

    pub fn check(&self) -> Result<(), String> {
        let s = self.cidr();
        if self.id == 0 || self.id == u32::MAX {
            return Err(format!("subnet {s}: invalid id"));
        }
        if !(8..=30).contains(&self.prefix_len) || u32::from(self.network) & !mask(self.prefix_len) != 0 {
            return Err(format!("subnet {s}: invalid network"));
        }
        if !valid_interface(&self.interface) {
            return Err(format!("subnet {s}: invalid interface {:?}", self.interface));
        }
        if !self.contains(self.pool_start) || !self.contains(self.pool_end) || self.pool_start > self.pool_end {
            return Err(format!("subnet {s}: pool outside the subnet or reversed"));
        }
        if self.routers.len() > MAX_SERVERS || self.dns_servers.len() > MAX_SERVERS {
            return Err(format!("subnet {s}: too many routers or DNS servers"));
        }
        if self.domain_name.as_deref().is_some_and(|d| !valid_domain(d)) {
            return Err(format!("subnet {s}: invalid domain name"));
        }
        if self.valid_lifetime < MIN_LIFETIME
            || self.max_valid_lifetime > MAX_LIFETIME
            || self.valid_lifetime > self.max_valid_lifetime
        {
            return Err(format!("subnet {s}: lease times out of range"));
        }
        check_options(&self.options, &s)?;
        // the options the subnet's own fields set
        let own = [
            (!self.routers.is_empty()).then_some("routers"),
            (!self.dns_servers.is_empty()).then_some("domain-name-servers"),
            self.domain_name.is_some().then_some("domain-name"),
        ];
        if let Some(o) = self.options.iter().find(|o| own.contains(&Some(o.name.as_str()))) {
            return Err(format!("subnet {s}: option {} also set by the subnet", o.name));
        }
        if self.reservations.len() > MAX_RESERVATIONS {
            return Err(format!("subnet {s}: more than {MAX_RESERVATIONS} reservations"));
        }
        let mut macs = std::collections::HashSet::new();
        let mut ips = std::collections::HashSet::new();
        for r in &self.reservations {
            if !valid_mac(&r.hw_address) || !valid_hostname(&r.hostname) {
                return Err(format!("subnet {s}: invalid reservation {:?} {:?}", r.hw_address, r.hostname));
            }
            if !self.contains(r.ip) {
                return Err(format!("subnet {s}: reservation {} outside the subnet", r.ip));
            }
            if !macs.insert(r.hw_address.as_str()) || !ips.insert(r.ip) {
                return Err(format!("subnet {s}: reservation {} {} twice", r.hw_address, r.ip));
            }
        }
        Ok(())
    }
}

fn check_options(options: &[DhcpOption], scope: &str) -> Result<(), String> {
    if options.len() > MAX_OPTIONS {
        return Err(format!("{scope}: more than {MAX_OPTIONS} options"));
    }
    let mut names = std::collections::HashSet::new();
    for o in options {
        o.check().map_err(|e| format!("{scope}: {e}"))?;
        if !names.insert(o.name.as_str()) {
            return Err(format!("{scope}: option {} twice", o.name));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpApply {
    /// Kea runs (started, reloaded on a change) or is stopped.
    pub running: bool,
    /// Restart Kea even when nothing changed (a running one only).
    #[serde(default)]
    pub restart: bool,
    #[serde(default)]
    pub subnets: Vec<DhcpSubnet>,
    /// Options of every subnet.
    #[serde(default)]
    pub options: Vec<DhcpOption>,
}

impl DhcpApply {
    pub fn check(&self) -> Result<(), String> {
        if self.subnets.len() > MAX_SUBNETS {
            return Err(format!("more than {MAX_SUBNETS} subnets"));
        }
        check_options(&self.options, "global")?;
        let mut ids = std::collections::HashSet::new();
        let mut nets = std::collections::HashSet::new();
        for s in &self.subnets {
            s.check()?;
            if !ids.insert(s.id) {
                return Err(format!("subnet id {} twice", s.id));
            }
            if !nets.insert((s.network, s.prefix_len)) {
                return Err(format!("subnet {} twice", s.cidr()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DhcpApplyReply {
    /// kea-dhcp4.conf was rewritten.
    pub changed: bool,
    pub started: bool,
    pub reloaded: bool,
    pub restarted: bool,
    pub stopped: bool,
    /// Interfaces of the configuration not present now: left out until
    /// they appear (madmind adds them then).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_interfaces: Vec<String>,
    /// Why the configuration was not brought in line (Kea refused it: the
    /// previous file is back).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DhcpRenderReply {
    /// kea-dhcp4.conf as it would be written.
    pub config: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DhcpStatusReply {
    /// kea-dhcp4-server.service is active.
    pub active: bool,
    /// systemd's state of the unit (active, inactive, failed, ...).
    pub state: String,
    /// Seconds since Kea (re)loaded its configuration, when it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime: Option<u64>,
    /// The last apply's error, until one succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DhcpLease {
    pub ip: String,
    pub hw_address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    pub subnet_id: u32,
    /// Unix time of the last transmission to the client.
    pub cltt: u64,
    pub valid_lifetime: u64,
    /// 0 assigned, 1 declined, 2 expired and reclaimed.
    pub state: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DhcpLeasesReply {
    /// Kea's leases (empty when it is not running).
    pub leases: Vec<DhcpLease>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Addr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn subnet() -> DhcpSubnet {
        DhcpSubnet {
            id: 7,
            network: net("192.168.50.0"),
            prefix_len: 24,
            interface: "ens19".into(),
            pool_start: net("192.168.50.100"),
            pool_end: net("192.168.50.200"),
            routers: vec![net("192.168.50.1")],
            dns_servers: vec![net("1.1.1.1")],
            domain_name: Some("lab.local".into()),
            valid_lifetime: 86400,
            max_valid_lifetime: 172800,
            options: vec![DhcpOption { name: "ntp-servers".into(), data: "192.168.50.1".into() }],
            reservations: vec![DhcpReservation {
                hw_address: "aa:bb:cc:dd:ee:01".into(),
                ip: net("192.168.50.10"),
                hostname: "printer".into(),
            }],
        }
    }

    #[test]
    fn options() {
        use OptionKind::*;
        for (k, ok) in [
            (Ipv4List, "10.0.0.1, 10.0.0.2"),
            (Bool, "false"),
            (U16, "1500"),
            (I32, "-3600"),
            (Text, "pxelinux.0"),
            (Text, "a,b"),
            (FqdnList, "a.example.org, b.example.org"),
            (U16List, "6, 15"),
            (Ipv4Pairs, "10.1.0.0, 10.0.0.1"),
            (ClasslessRoutes, "10.1.0.0/16 - 10.0.0.1, 0.0.0.0/0 - 10.0.0.254"),
        ] {
            assert!(valid_option_data(k, ok), "{k:?} {ok}");
        }
        for (k, bad) in [
            (Ipv4List, "pool.ntp.org"),
            (Ipv4List, ""),
            (Bool, "yes"),
            (U8, "256"),
            (U16, "+1"),
            (Text, "a\nb"),
            (Text, "a\\,b"),
            (FqdnList, "a b"),
            (Ipv4Pairs, "10.1.0.0"),
            (ClasslessRoutes, "10.1.0.0/33 - 10.0.0.1"),
        ] {
            assert!(!valid_option_data(k, bad), "{k:?} {bad:?}");
        }
        assert!(DhcpOption { name: "sip-server".into(), data: "10.0.0.1".into() }.check().is_err());
        assert!(option_kind("subnet-mask").is_none());
    }

    #[test]
    fn subnets() {
        let s = subnet();
        assert!(s.check().is_ok());
        assert!(s.contains(net("192.168.50.255")) && !s.contains(net("192.168.51.1")));
        let bad = |f: &dyn Fn(&mut DhcpSubnet)| {
            let mut s = subnet();
            f(&mut s);
            s.check().is_err()
        };
        assert!(bad(&|s| s.id = 0));
        assert!(bad(&|s| s.network = net("192.168.50.1")));
        assert!(bad(&|s| s.prefix_len = 31));
        assert!(bad(&|s| s.interface = "eth0; x".into()));
        assert!(bad(&|s| s.pool_end = net("192.168.51.10")));
        assert!(bad(&|s| s.pool_start = net("192.168.50.201")));
        assert!(bad(&|s| s.valid_lifetime = 200_000));
        assert!(bad(&|s| s.domain_name = Some("a b".into())));
        assert!(bad(&|s| s.options.push(DhcpOption { name: "routers".into(), data: "192.168.50.2".into() })));
        assert!(bad(&|s| s.reservations[0].ip = net("10.0.0.1")));
        assert!(bad(&|s| s.reservations[0].hw_address = "AA:BB:CC:DD:EE:01".into()));
        assert!(bad(&|s| s.reservations[0].hostname = "-x".into()));
        assert!(bad(&|s| {
            let r = s.reservations[0].clone();
            s.reservations.push(DhcpReservation { hw_address: "aa:bb:cc:dd:ee:02".into(), ..r });
        }));

        let mut a = DhcpApply { running: true, restart: false, subnets: vec![subnet(), subnet()], options: vec![] };
        assert!(a.check().is_err());
        a.subnets[1].id = 8;
        assert!(a.check().err().unwrap_or_default().contains("twice"));
        a.subnets[1].network = net("192.168.60.0");
        a.subnets[1].pool_start = net("192.168.60.100");
        a.subnets[1].pool_end = net("192.168.60.200");
        a.subnets[1].reservations.clear();
        assert!(a.check().is_ok());
        a.options.push(DhcpOption { name: "time-offset".into(), data: "x".into() });
        assert!(a.check().is_err());
    }
}
