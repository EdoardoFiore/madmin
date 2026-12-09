//! The system's own network: netplan files, the /32 addresses of the
//! firewall's IP pools.
//!
//! The caller gives typed values; the file name, its format and the commands
//! are madmind's. Only MADMIN's files (`99-madmin-<interface>.yaml`) are
//! written or deleted, and only /32 addresses are added or removed.

use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::firewall::IfName;

/// Most addresses and DNS servers of one interface.
pub const ADDRESSES_MAX: usize = 256;
/// Most pool addresses in one call.
pub const POOL_ADDRESSES_MAX: usize = 8192;

/// A real interface's name: no pattern (`+`), nothing a file name cannot hold.
fn check_interface(i: &IfName) -> Result<(), String> {
    let s = i.as_str();
    if s.contains(['+', '@', '/']) || s.starts_with(['.', '-']) {
        return Err(format!("interface {s:?}: not a name"));
    }
    Ok(())
}

fn is_host(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
}

/// `a.b.c.d/n`, a host address of its network.
fn check_cidr(s: &str) -> Result<(), String> {
    let bad = || format!("address {s:?}: not a host address with its prefix");
    let (addr, prefix) = s.split_once('/').ok_or_else(bad)?;
    let addr: Ipv4Addr = addr.parse().map_err(|_| bad())?;
    if prefix.is_empty() || prefix.len() > 2 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let prefix: u32 = prefix.parse().map_err(|_| bad())?;
    if !(1..=32).contains(&prefix) || !is_host(addr) {
        return Err(bad());
    }
    let host = u32::from(addr) & u32::MAX.checked_shr(prefix).unwrap_or(0);
    let all = u32::MAX.checked_shr(prefix).unwrap_or(0);
    if prefix < 31 && (host == 0 || host == all) {
        return Err(bad());
    }
    Ok(())
}

/// The netplan file of one interface, written and checked (`netplan
/// generate`); the previous one is put back when netplan refuses it.
/// Nothing changes on the interface until `netplan_apply`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetplanSet {
    pub interface: IfName,
    pub dhcp4: bool,
    /// With `dhcp4` off: addresses with their prefix (`192.168.1.1/24`).
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub mtu: Option<u16>,
}

impl NetplanSet {
    pub fn check(&self) -> Result<(), String> {
        check_interface(&self.interface)?;
        if self.addresses.len() > ADDRESSES_MAX || self.dns_servers.len() > ADDRESSES_MAX {
            return Err(format!("at most {ADDRESSES_MAX} addresses"));
        }
        if self.dhcp4 && !(self.addresses.is_empty() && self.gateway.is_none() && self.dns_servers.is_empty()) {
            return Err("addresses, gateway and DNS servers: only without dhcp4".into());
        }
        self.addresses.iter().try_for_each(|a| check_cidr(a))?;
        if let Some(g) = self.gateway.filter(|g| !is_host(*g)) {
            return Err(format!("gateway {g}: not a host address"));
        }
        if let Some(m) = self.mtu.filter(|m| !(576..=9000).contains(m)) {
            return Err(format!("mtu {m}: from 576 to 9000"));
        }
        Ok(())
    }
}

/// Remove MADMIN's netplan file of one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetplanDelete {
    pub interface: IfName,
}

impl NetplanDelete {
    pub fn check(&self) -> Result<(), String> {
        check_interface(&self.interface)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NetplanChangeReply {
    /// False: the file already was as asked (or was not there to delete).
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NetplanFile {
    pub name: String,
    pub content: String,
}

/// The netplan files in the order netplan reads them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NetplanReadReply {
    pub files: Vec<NetplanFile>,
    /// Names of the files not returned: they hold credentials (Wi-Fi,
    /// 802.1X, tunnels) or could not be read.
    pub withheld: Vec<String>,
}

/// One /32 of an IP pool on an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolAddress {
    pub ip: Ipv4Addr,
    pub dev: IfName,
}

/// The /32 addresses that make the machine answer ARP for the IP pools.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolAddresses {
    #[serde(default)]
    pub add: Vec<PoolAddress>,
    #[serde(default)]
    pub remove: Vec<PoolAddress>,
}

impl PoolAddresses {
    pub fn check(&self) -> Result<(), String> {
        if self.add.len() + self.remove.len() > POOL_ADDRESSES_MAX {
            return Err(format!("at most {POOL_ADDRESSES_MAX} addresses"));
        }
        for a in self.add.iter().chain(&self.remove) {
            check_interface(&a.dev)?;
            if !is_host(a.ip) {
                return Err(format!("address {}: not a host address", a.ip));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PoolAddressesReply {
    /// Not added or not removed; the others were.
    pub failed: Vec<PoolAddress>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(v: serde_json::Value) -> Result<(), String> {
        serde_json::from_value::<NetplanSet>(v).map_err(|e| e.to_string())?.check()
    }

    #[test]
    fn netplan_values() {
        for ok in [
            json!({"interface": "eth0", "dhcp4": true}),
            json!({"interface": "enp1s0.10", "dhcp4": false, "addresses": ["192.168.1.1/24", "10.0.0.0/31"],
                   "gateway": "192.168.1.254", "dns_servers": ["1.1.1.1"], "mtu": 1400}),
            json!({"interface": "eth0", "dhcp4": false, "addresses": ["203.0.113.7/32"]}),
        ] {
            assert_eq!(set(ok.clone()), Ok(()), "{ok}");
        }
        for bad in [
            json!({"interface": "../x", "dhcp4": true}),
            json!({"interface": "..", "dhcp4": true}),
            json!({"interface": "eth+", "dhcp4": true}),
            json!({"interface": "eth0", "dhcp4": true, "addresses": ["192.168.1.1/24"]}),
            json!({"interface": "eth0", "dhcp4": false, "addresses": ["192.168.1.0/24"]}),
            json!({"interface": "eth0", "dhcp4": false, "addresses": ["192.168.1.255/24"]}),
            json!({"interface": "eth0", "dhcp4": false, "addresses": ["192.168.1.1"]}),
            json!({"interface": "eth0", "dhcp4": false, "addresses": ["192.168.1.1/24\n"]}),
            json!({"interface": "eth0", "dhcp4": false, "gateway": "0.0.0.0"}),
            json!({"interface": "eth0", "dhcp4": false, "mtu": 100}),
            json!({"interface": "eth0", "dhcp4": true, "renderer": "x"}),
        ] {
            assert!(set(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn pool_addresses() {
        let check = |v: serde_json::Value| {
            serde_json::from_value::<PoolAddresses>(v).map_err(|e| e.to_string()).and_then(|p| p.check())
        };
        assert_eq!(check(json!({"add": [{"ip": "203.0.113.9", "dev": "eth0"}]})), Ok(()));
        assert!(check(json!({"add": [{"ip": "127.0.0.1", "dev": "eth0"}]})).is_err());
        assert!(check(json!({"remove": [{"ip": "203.0.113.9", "dev": "eth+"}]})).is_err());
        assert!(check(json!({"remove": [{"ip": "203.0.113.9/24", "dev": "eth0"}]})).is_err());
    }
}
