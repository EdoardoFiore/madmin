//! WireGuard interfaces as madmind keeps them (`wg_apply`, `wg_status`).
//!
//! The caller sends the whole desired set: every interface madmind manages
//! that is not in it is removed, every one in it is created or brought in
//! line (keys, port, peers, addresses, routes). No wg-quick, no config file:
//! links, addresses, routes and rules over rtnetlink, the device over the
//! `wireguard` generic netlink family. A key never appears in a reply, an
//! error or a log line.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// Most interfaces, peers per interface, allowed IPs per peer.
pub const MAX_INTERFACES: usize = 64;
pub const MAX_PEERS: usize = 10_000;
pub const MAX_ALLOWED_IPS: usize = 1024;
/// First routing table (and fwmark) of an interface routing the default
/// route through itself, as wg-quick numbers it.
pub const POLICY_TABLE_BASE: u32 = 51820;

/// A Curve25519 key, base64 as `wg` prints it (32 bytes). Debug and errors
/// never show it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WgKey([u8; 32]);

impl WgKey {
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
}

impl fmt::Debug for WgKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WgKey(..)")
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_value(c: u8) -> Option<u32> {
    B64.iter().position(|&x| x == c).map(|p| p as u32)
}

impl TryFrom<String> for WgKey {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let bad = || "invalid WireGuard key (base64 of 32 bytes)".to_string();
        let b = s.as_bytes();
        if b.len() != 44 || b[43] != b'=' {
            return Err(bad());
        }
        let mut out = [0u8; 33];
        for (i, chunk) in b.chunks(4).enumerate() {
            let mut n = 0u32;
            for (j, &c) in chunk.iter().enumerate() {
                let v = if c == b'=' && i == 10 && j == 3 { 0 } else { b64_value(c).ok_or_else(bad)? };
                n = (n << 6) | v;
            }
            out[i * 3] = (n >> 16) as u8;
            out[i * 3 + 1] = (n >> 8) as u8;
            out[i * 3 + 2] = n as u8;
        }
        // the 2 bits after the 32nd byte must be zero (canonical encoding)
        if out[32] != 0 {
            return Err(bad());
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&out[..32]);
        Ok(Self(k))
    }
}

impl From<WgKey> for String {
    fn from(k: WgKey) -> String {
        let mut s = String::with_capacity(44);
        let mut buf = [0u8; 33];
        buf[..32].copy_from_slice(&k.0);
        for i in 0..11 {
            let n = (u32::from(buf[i * 3]) << 16) | (u32::from(buf[i * 3 + 1]) << 8) | u32::from(buf[i * 3 + 2]);
            for j in 0..4 {
                if i == 10 && j == 3 {
                    s.push('=');
                } else {
                    s.push(B64[((n >> (18 - 6 * j)) & 63) as usize] as char);
                }
            }
        }
        s
    }
}

impl JsonSchema for WgKey {
    fn schema_name() -> Cow<'static, str> {
        "WgKey".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "string", "pattern": "^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$"})
    }
}

/// An IPv4 or IPv6 network (`10.8.0.0/24`, `fd00::/64`) or address with its
/// prefix (`10.8.0.1/24`, an interface address keeps its host bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpNet {
    /// The network address (host bits cleared).
    pub fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let m = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                IpAddr::V4((u32::from(a) & m).into())
            }
            IpAddr::V6(a) => {
                let m = if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                IpAddr::V6((u128::from(a) & m).into())
            }
        }
    }
    pub fn is_default(&self) -> bool {
        self.prefix == 0
    }
}

impl FromStr for IpNet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid IP network: {s:?}");
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| bad())?
            }
            Some(_) => return Err(bad()),
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(Self { addr, prefix })
    }
}

impl TryFrom<String> for IpNet {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<IpNet> for String {
    fn from(n: IpNet) -> String {
        n.to_string()
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl JsonSchema for IpNet {
    fn schema_name() -> Cow<'static, str> {
        "IpNet".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "string", "maxLength": 43})
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgPeer {
    pub public_key: WgKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<WgKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// `a.b.c.d:port` or `[v6]:port`: a name is resolved by the caller
    /// (madmind has no network socket).
    #[schemars(with = "Option<String>")]
    pub endpoint: Option<SocketAddr>,
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    /// Seconds, 1-65535.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgInterface {
    /// Interface name: letters, digits, `_` `-` `.`, at most 15.
    pub name: String,
    pub private_key: WgKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub peers: Vec<WgPeer>,
    /// Routes through the interface (main table), as wg-quick adds them for
    /// the peers' allowed IPs. A default route (`0.0.0.0/0`, `::/0`) is
    /// taken through a table of its own and the rules wg-quick uses (the
    /// tunnel's own packets carry its fwmark and keep the main table).
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// DNS servers for the interface (systemd-resolved, as wg-quick sets them).
    #[serde(default)]
    pub dns: Vec<IpAddr>,
}

impl WgInterface {
    pub fn check(&self) -> Result<(), String> {
        let n = self.name.as_bytes();
        if n.is_empty()
            || n.len() > 15
            || !n.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || matches!(self.name.as_str(), "." | "..")
            || self.name == "lo"
        {
            return Err(format!("invalid interface name: {:?}", self.name));
        }
        if self.listen_port == Some(0) {
            return Err(format!("{}: listen port 0", self.name));
        }
        if let Some(m) = self.mtu
            && !(1280..=9000).contains(&m)
        {
            return Err(format!("{}: MTU {m} out of 1280-9000", self.name));
        }
        if self.peers.len() > MAX_PEERS {
            return Err(format!("{}: more than {MAX_PEERS} peers", self.name));
        }
        let mut keys = std::collections::HashSet::new();
        for p in &self.peers {
            if !keys.insert(p.public_key.bytes()) {
                return Err(format!("{}: a peer key appears twice", self.name));
            }
            if p.allowed_ips.len() > MAX_ALLOWED_IPS {
                return Err(format!("{}: a peer has more than {MAX_ALLOWED_IPS} allowed IPs", self.name));
            }
            if p.keepalive == Some(0) {
                return Err(format!("{}: keepalive 0", self.name));
            }
        }
        if self.addresses.len() > 16 || self.routes.len() > MAX_ALLOWED_IPS || self.dns.len() > 8 {
            return Err(format!("{}: too many addresses, routes or DNS servers", self.name));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgApply {
    pub interfaces: Vec<WgInterface>,
}

impl WgApply {
    pub fn check(&self) -> Result<(), String> {
        if self.interfaces.len() > MAX_INTERFACES {
            return Err(format!("more than {MAX_INTERFACES} interfaces"));
        }
        let mut names = std::collections::HashSet::new();
        for i in &self.interfaces {
            i.check()?;
            if !names.insert(i.name.as_str()) {
                return Err(format!("interface {} appears twice", i.name));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgIfaceError {
    pub interface: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgApplyReply {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
    /// Interfaces that could not be brought in line; the others were.
    pub errors: Vec<WgIfaceError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgPeerStatus {
    pub public_key: WgKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<IpNet>,
    /// Unix seconds; 0 = never.
    pub last_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgIfaceStatus {
    pub name: String,
    pub up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<WgKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    pub peers: Vec<WgPeerStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgStatusReply {
    /// The WireGuard interfaces madmind manages that exist.
    pub interfaces: Vec<WgIfaceStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_reject() {
        let s = "YH5x1e0b9bG0w0d2gq6yQ4H8eB4Qz2Gk3Zl1lV8bRmc=".to_string();
        let k = WgKey::try_from(s.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(String::from(k.clone()), s);
        assert_eq!(format!("{k:?}"), "WgKey(..)");
        for bad in [
            "",
            "YH5x1e0b9bG0w0d2gq6yQ4H8eB4Qz2Gk3Zl1lV8bRmc",
            "YH5x1e0b9bG0w0d2gq6yQ4H8eB4Qz2Gk3Zl1lV8bRmd=",
            "YH5x1e0b9bG0w0d2gq6yQ4H8eB4Qz2Gk3Zl1lV8bR!c=",
        ] {
            assert!(WgKey::try_from(bad.to_string()).is_err(), "{bad}");
        }
        assert_eq!(String::from(WgKey::from_bytes([0; 32])), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }

    #[test]
    fn nets_and_endpoints() {
        let n: IpNet = "10.8.0.1/24".parse().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(n.network().to_string(), "10.8.0.0");
        assert_eq!("fd00::1".parse::<IpNet>().map(|n| n.prefix), Ok(128));
        assert!("10.0.0.0/33".parse::<IpNet>().is_err());
        assert!("10.0.0.0/+8".parse::<IpNet>().is_err());
        let p: Result<WgPeer, _> = serde_json::from_str(
            r#"{"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": "[2001:db8::1]:443"}"#,
        );
        assert!(p.is_ok_and(|p| p.endpoint.is_some_and(|e| e.port() == 443)));
        let p: Result<WgPeer, _> = serde_json::from_str(
            r#"{"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": "vpn.example.com:51820"}"#,
        );
        assert!(p.is_err());
    }

    #[test]
    fn interface_checks() {
        let key = WgKey::from_bytes([1; 32]);
        let mut i = WgInterface {
            name: "wg0".into(),
            private_key: key.clone(),
            listen_port: Some(51820),
            addresses: vec![],
            mtu: None,
            peers: vec![],
            routes: vec![],
            dns: vec![],
        };
        assert!(i.check().is_ok());
        for bad in ["", "lo", "a/b", "wg 0", "0123456789abcdef", ".."] {
            i.name = bad.into();
            assert!(i.check().is_err(), "{bad}");
        }
        i.name = "wg0".into();
        let peer =
            WgPeer { public_key: key, preshared_key: None, endpoint: None, allowed_ips: vec![], keepalive: None };
        i.peers = vec![peer.clone(), peer];
        assert!(i.check().is_err());
    }
}
