//! WireGuard interfaces (`wg_apply`, `wg_status`), with no wg-quick and no
//! config file: links, addresses, routes and rules over rtnetlink, keys and
//! peers over the `wireguard` generic netlink family.
//!
//! `wg_apply` gets the whole desired set. Each interface is brought in line
//! by difference (a peer that did not change keeps its session); a managed
//! interface missing from the set is deleted. An interface whose routes hold
//! a default route gets a routing table and fwmark of its own and the two
//! rules wg-quick adds ("not fwmark T lookup T", "lookup main
//! suppress_prefixlength 0"), at fixed priorities so they are recognised.
//! The last set is kept (0600, it holds keys) and applied again when madmind
//! starts, so the tunnels come up at boot without the backend.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::process::Command;

use madmind_api::wireguard::{
    IpNet, MAX_INTERFACES, POLICY_TABLE_BASE, WgApply, WgApplyReply, WgIfaceError, WgIfaceStatus, WgInterface, WgKey,
    WgPeer, WgPeerStatus, WgStatusReply,
};
use netlink_sys::protocols::{NETLINK_GENERIC, NETLINK_ROUTE};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::nl::{self, Msg, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, Nl};

pub const STATE_PATH: &str = "/var/lib/madmind/wireguard.json";
const RESOLVECTL: &str = "/usr/bin/resolvectl";
const SRC_VALID_MARK: &str = "/proc/sys/net/ipv4/conf/all/src_valid_mark";

// rtnetlink
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFF_UP: u32 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u32 = 254;
/// Routes madmind adds carry this protocol (`ip route` shows "proto 77").
const RTPROT_MADMIN: u8 = 77;
const RTN_UNICAST: u8 = 1;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_NOWHERE: u8 = 255;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 2;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// The suppress rule; "not fwmark T lookup T" of slot s at +1+s.
const RULE_PRIORITY: u32 = 31000;

const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;

// generic netlink
const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_GENL_VERSION: u8 = 1;
const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
/// A set-device message is cut after this many bytes (peers go on in the next).
const CHUNK: usize = 32 * 1024;

fn os_err(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// EEXIST on add, ENOENT/ESRCH on delete: already as wanted.
fn tolerate(r: io::Result<Vec<nl::Reply>>, codes: &[i32]) -> io::Result<()> {
    match r {
        Ok(_) => Ok(()),
        Err(e) if codes.contains(&os_err(&e)) => Ok(()),
        Err(e) => Err(e),
    }
}

fn family(a: &IpAddr) -> u8 {
    if a.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn ip_bytes(a: &IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn ip_from(family: u8, d: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(d.get(..4)?).ok()?))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(d.get(..16)?).ok()?))),
        _ => None,
    }
}

fn unspecified(family: u8) -> IpAddr {
    if family == AF_INET { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) }
}

fn normal(n: &IpNet) -> IpNet {
    IpNet { addr: n.network(), prefix: n.prefix }
}

// --- Links ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    index: u32,
    name: String,
    kind: Option<String>,
    up: bool,
    mtu: u32,
}

impl Link {
    fn is_wireguard(&self) -> bool {
        self.kind.as_deref() == Some("wireguard")
    }
}

fn ifinfo(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    h
}

fn parse_link(p: &[u8]) -> Option<Link> {
    let index = nl::ne32(p.get(4..8)?)?;
    let flags = nl::ne32(p.get(8..12)?)?;
    let (mut name, mut kind, mut mtu) = (None, None, 0);
    for (k, v) in nl::attrs(p.get(16..)?) {
        match k {
            IFLA_IFNAME => name = nl::string(v),
            IFLA_MTU => mtu = nl::ne32(v).unwrap_or(0),
            IFLA_LINKINFO => {
                for (k2, v2) in nl::attrs(v) {
                    if k2 == IFLA_INFO_KIND {
                        kind = nl::string(v2);
                    }
                }
            }
            _ => {}
        }
    }
    Some(Link { index, name: name?, kind, up: flags & IFF_UP != 0, mtu })
}

fn links(rt: &mut Nl) -> io::Result<HashMap<String, Link>> {
    let replies = rt.call(Msg::new(RTM_GETLINK, NLM_F_DUMP, &ifinfo(0, 0, 0)))?;
    Ok(replies
        .iter()
        .filter(|r| r.kind == RTM_NEWLINK)
        .filter_map(|r| parse_link(&r.payload))
        .map(|l| (l.name.clone(), l))
        .collect())
}

fn link(rt: &mut Nl, name: &str) -> io::Result<Option<Link>> {
    let mut m = Msg::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    m.str(IFLA_IFNAME, name);
    match rt.call(m) {
        Ok(r) => Ok(r.iter().filter(|r| r.kind == RTM_NEWLINK).find_map(|r| parse_link(&r.payload))),
        Err(e) if os_err(&e) == ENODEV => Ok(None),
        Err(e) => Err(e),
    }
}

fn create_link(rt: &mut Nl, name: &str, mtu: Option<u16>) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    m.str(IFLA_IFNAME, name);
    if let Some(mtu) = mtu {
        m.u32(IFLA_MTU, mtu.into());
    }
    m.begin(IFLA_LINKINFO).str(IFLA_INFO_KIND, "wireguard").end();
    rt.call(m).map(drop)
}

fn set_link(rt: &mut Nl, index: u32, up: bool, mtu: Option<u32>) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, 0, &ifinfo(index, if up { IFF_UP } else { 0 }, IFF_UP));
    if let Some(mtu) = mtu {
        m.u32(IFLA_MTU, mtu);
    }
    rt.call(m).map(drop)
}

fn delete_link(rt: &mut Nl, index: u32) -> io::Result<()> {
    tolerate(rt.call(Msg::new(RTM_DELLINK, 0, &ifinfo(index, 0, 0))), &[ENODEV])
}

// --- Addresses -----------------------------------------------------------------

fn addr_msg(kind: u16, flags: u16, index: u32, n: &IpNet) -> Msg {
    let fam = family(&n.addr);
    let mut h = [fam, n.prefix, 0, 0, 0, 0, 0, 0];
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    let mut m = Msg::new(kind, flags, &h);
    let b = ip_bytes(&n.addr);
    if fam == AF_INET {
        m.attr(IFA_LOCAL, &b);
    }
    m.attr(IFA_ADDRESS, &b);
    m
}

fn parse_addr(p: &[u8]) -> Option<(u32, IpNet)> {
    let (fam, prefix) = (*p.first()?, *p.get(1)?);
    let index = nl::ne32(p.get(4..8)?)?;
    let (mut local, mut address) = (None, None);
    for (k, v) in nl::attrs(p.get(8..)?) {
        match k {
            IFA_LOCAL => local = ip_from(fam, v),
            IFA_ADDRESS => address = ip_from(fam, v),
            _ => {}
        }
    }
    Some((index, IpNet { addr: local.or(address)?, prefix }))
}

fn addresses(rt: &mut Nl, index: u32) -> io::Result<Vec<IpNet>> {
    let replies = rt.call(Msg::new(RTM_GETADDR, NLM_F_DUMP, &[0u8; 8]))?;
    Ok(replies
        .iter()
        .filter(|r| r.kind == RTM_NEWADDR)
        .filter_map(|r| parse_addr(&r.payload))
        .filter(|(i, _)| *i == index)
        .map(|(_, n)| n)
        .collect())
}

// --- Routes --------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Route {
    dst: IpAddr,
    prefix: u8,
    table: u32,
}

fn route_msg(kind: u16, flags: u16, index: u32, r: &Route) -> Msg {
    let fam = family(&r.dst);
    let (scope, rtype) = if kind == RTM_DELROUTE {
        (RT_SCOPE_NOWHERE, 0)
    } else if fam == AF_INET {
        (RT_SCOPE_LINK, RTN_UNICAST)
    } else {
        (RT_SCOPE_UNIVERSE, RTN_UNICAST)
    };
    let table8 = if r.table < 256 { r.table as u8 } else { 0 };
    let h = [fam, r.prefix, 0, 0, table8, RTPROT_MADMIN, scope, rtype, 0, 0, 0, 0];
    let mut m = Msg::new(kind, flags, &h);
    if r.prefix > 0 {
        m.attr(RTA_DST, &ip_bytes(&r.dst));
    }
    m.u32(RTA_OIF, index).u32(RTA_TABLE, r.table);
    m
}

/// A route of ours: (interface index, route).
fn parse_route(p: &[u8]) -> Option<(u32, Route)> {
    let (fam, prefix, protocol) = (*p.first()?, *p.get(1)?, *p.get(5)?);
    if protocol != RTPROT_MADMIN {
        return None;
    }
    let mut table = u32::from(*p.get(4)?);
    let (mut oif, mut dst) = (None, unspecified(fam));
    for (k, v) in nl::attrs(p.get(12..)?) {
        match k {
            RTA_TABLE => table = nl::ne32(v).unwrap_or(table),
            RTA_OIF => oif = nl::ne32(v),
            RTA_DST => dst = ip_from(fam, v)?,
            _ => {}
        }
    }
    Some((oif?, Route { dst, prefix, table }))
}

fn routes(rt: &mut Nl, index: u32) -> io::Result<Vec<Route>> {
    let replies = rt.call(Msg::new(RTM_GETROUTE, NLM_F_DUMP, &[0u8; 12]))?;
    Ok(replies
        .iter()
        .filter(|r| r.kind == RTM_NEWROUTE)
        .filter_map(|r| parse_route(&r.payload))
        .filter(|(i, _)| *i == index)
        .map(|(_, r)| r)
        .collect())
}

/// The routes an interface wants: its prefixes in main, a default route in
/// its own table.
fn wanted_routes(want: &WgInterface, table: u32) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    for r in &want.routes {
        let route = if r.is_default() {
            Route { dst: unspecified(family(&r.addr)), prefix: 0, table }
        } else {
            Route { dst: r.network(), prefix: r.prefix, table: RT_TABLE_MAIN }
        };
        if !out.contains(&route) {
            out.push(route);
        }
    }
    out
}

fn has_default(want: &WgInterface) -> bool {
    want.routes.iter().any(IpNet::is_default)
}

// --- Rules ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Rule {
    family: u8,
    priority: u32,
    table: u32,
    fwmark: u32,
    invert: bool,
    suppress: Option<u32>,
}

impl Rule {
    /// Ours: at our priorities, or toward a table of ours (wg-quick's own
    /// leftovers use the same tables).
    fn ours(&self) -> bool {
        (RULE_PRIORITY..=RULE_PRIORITY + MAX_INTERFACES as u32).contains(&self.priority) || policy_table(self.table)
    }
}

fn policy_table(t: u32) -> bool {
    (POLICY_TABLE_BASE..POLICY_TABLE_BASE + MAX_INTERFACES as u32).contains(&t)
}

fn rule_msg(kind: u16, flags: u16, r: &Rule) -> Msg {
    let table8 = if r.table < 256 { r.table as u8 } else { 0 };
    let mut h = [r.family, 0, 0, 0, table8, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    h[8..12].copy_from_slice(&(if r.invert { FIB_RULE_INVERT } else { 0 }).to_ne_bytes());
    let mut m = Msg::new(kind, flags, &h);
    m.u32(FRA_PRIORITY, r.priority).u32(FRA_TABLE, r.table);
    if r.fwmark != 0 {
        m.u32(FRA_FWMARK, r.fwmark).u32(FRA_FWMASK, u32::MAX);
    }
    if let Some(s) = r.suppress {
        m.u32(FRA_SUPPRESS_PREFIXLEN, s);
    }
    m
}

fn parse_rule(p: &[u8]) -> Option<Rule> {
    let flags = nl::ne32(p.get(8..12)?)?;
    let mut r = Rule {
        family: *p.first()?,
        priority: 0,
        table: u32::from(*p.get(4)?),
        fwmark: 0,
        invert: flags & FIB_RULE_INVERT != 0,
        suppress: None,
    };
    for (k, v) in nl::attrs(p.get(12..)?) {
        match k {
            FRA_PRIORITY => r.priority = nl::ne32(v).unwrap_or(0),
            FRA_TABLE => r.table = nl::ne32(v).unwrap_or(r.table),
            FRA_FWMARK => r.fwmark = nl::ne32(v).unwrap_or(0),
            FRA_SUPPRESS_PREFIXLEN => r.suppress = nl::ne32(v).filter(|&s| s != u32::MAX),
            _ => {}
        }
    }
    Some(r)
}

/// The rules the set wants: per family with a default route through a
/// tunnel, the suppress rule and one "not fwmark T lookup T" per interface.
fn wanted_rules(spec: &WgApply, slots: &BTreeMap<String, IfaceState>) -> Vec<Rule> {
    let mut out = Vec::new();
    for fam in [AF_INET, AF_INET6] {
        let users: Vec<u32> = spec
            .interfaces
            .iter()
            .filter(|i| i.routes.iter().any(|r| r.is_default() && family(&r.addr) == fam))
            .filter_map(|i| slots.get(&i.name).map(|s| s.slot))
            .collect();
        if users.is_empty() {
            continue;
        }
        out.push(Rule {
            family: fam,
            priority: RULE_PRIORITY,
            table: RT_TABLE_MAIN,
            fwmark: 0,
            invert: false,
            suppress: Some(0),
        });
        for slot in users {
            let t = POLICY_TABLE_BASE + slot;
            out.push(Rule {
                family: fam,
                priority: RULE_PRIORITY + 1 + slot,
                table: t,
                fwmark: t,
                invert: true,
                suppress: None,
            });
        }
    }
    out
}

fn reconcile_rules(rt: &mut Nl, wanted: &[Rule]) -> io::Result<()> {
    let replies = rt.call(Msg::new(RTM_GETRULE, NLM_F_DUMP, &[0u8; 12]))?;
    let have: Vec<Rule> =
        replies.iter().filter(|r| r.kind == RTM_NEWRULE).filter_map(|r| parse_rule(&r.payload)).collect();
    for r in have.iter().filter(|r| r.ours() && !wanted.contains(r)) {
        tolerate(rt.call(rule_msg(RTM_DELRULE, 0, r)), &[ENOENT])?;
    }
    for r in wanted.iter().filter(|r| !have.contains(r)) {
        tolerate(rt.call(rule_msg(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, r)), &[EEXIST])?;
    }
    Ok(())
}

// --- The WireGuard device --------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Device {
    private_key: Option<WgKey>,
    public_key: Option<WgKey>,
    listen_port: u16,
    fwmark: u32,
    peers: Vec<Peer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Peer {
    public_key: WgKey,
    preshared_key: Option<WgKey>,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    keepalive: u16,
    last_handshake: u64,
    rx: u64,
    tx: u64,
}

fn genl_header(cmd: u8) -> [u8; 4] {
    [cmd, WG_GENL_VERSION, 0, 0]
}

/// A key attribute; all zeros (no key) is None.
fn key(v: &[u8]) -> Option<WgKey> {
    let b: [u8; 32] = v.get(..32)?.try_into().ok()?;
    (b != [0; 32]).then(|| WgKey::from_bytes(b))
}

fn sockaddr(v: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes(v.get(2..4)?.try_into().ok()?);
    match nl::ne16(v)? {
        2 => Some(SocketAddr::V4(SocketAddrV4::new(<[u8; 4]>::try_from(v.get(4..8)?).ok()?.into(), port))),
        10 => {
            let flow = nl::ne32(v.get(4..8)?)?;
            let a: [u8; 16] = v.get(8..24)?.try_into().ok()?;
            let scope = nl::ne32(v.get(24..28)?)?;
            Some(SocketAddr::V6(SocketAddrV6::new(a.into(), port, flow, scope)))
        }
        _ => None,
    }
}

fn sockaddr_bytes(s: &SocketAddr) -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    match s {
        SocketAddr::V4(a) => {
            b.extend_from_slice(&u16::from(AF_INET).to_ne_bytes());
            b.extend_from_slice(&a.port().to_be_bytes());
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(a) => {
            b.extend_from_slice(&u16::from(AF_INET6).to_ne_bytes());
            b.extend_from_slice(&a.port().to_be_bytes());
            b.extend_from_slice(&a.flowinfo().to_ne_bytes());
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&a.scope_id().to_ne_bytes());
        }
    }
    b
}

fn parse_peer(p: &[u8]) -> Option<Peer> {
    let mut peer = Peer {
        public_key: WgKey::from_bytes([0; 32]),
        preshared_key: None,
        endpoint: None,
        allowed_ips: Vec::new(),
        keepalive: 0,
        last_handshake: 0,
        rx: 0,
        tx: 0,
    };
    let mut has_key = false;
    for (k, v) in nl::attrs(p) {
        match k {
            WGPEER_A_PUBLIC_KEY => {
                let b: [u8; 32] = v.get(..32)?.try_into().ok()?;
                peer.public_key = WgKey::from_bytes(b);
                has_key = true;
            }
            WGPEER_A_PRESHARED_KEY => peer.preshared_key = key(v),
            WGPEER_A_ENDPOINT => peer.endpoint = sockaddr(v),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => peer.keepalive = nl::ne16(v).unwrap_or(0),
            // struct __kernel_timespec: seconds first
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                peer.last_handshake = nl::ne64(v).map(|s| s as i64).unwrap_or(0).max(0) as u64;
            }
            WGPEER_A_RX_BYTES => peer.rx = nl::ne64(v).unwrap_or(0),
            WGPEER_A_TX_BYTES => peer.tx = nl::ne64(v).unwrap_or(0),
            WGPEER_A_ALLOWEDIPS => {
                for (_, a) in nl::attrs(v) {
                    let (mut fam, mut addr, mut cidr) = (None, None, None);
                    for (k2, v2) in nl::attrs(a) {
                        match k2 {
                            WGALLOWEDIP_A_FAMILY => fam = nl::ne16(v2),
                            WGALLOWEDIP_A_IPADDR => addr = Some(v2),
                            WGALLOWEDIP_A_CIDR_MASK => cidr = v2.first().copied(),
                            _ => {}
                        }
                    }
                    if let (Some(f), Some(a), Some(c)) = (fam, addr, cidr)
                        && let Some(ip) = ip_from(f as u8, a)
                    {
                        peer.allowed_ips.push(IpNet { addr: ip, prefix: c });
                    }
                }
            }
            _ => {}
        }
    }
    has_key.then_some(peer)
}

/// The device from the messages of a get-device dump (genl header first).
/// A peer cut between two messages comes back with its key again: its
/// allowed IPs are joined.
fn parse_device<'a>(msgs: impl Iterator<Item = &'a [u8]>) -> Device {
    let mut d = Device::default();
    for p in msgs {
        let Some(a) = p.get(4..) else { continue };
        for (k, v) in nl::attrs(a) {
            match k {
                WGDEVICE_A_PRIVATE_KEY => d.private_key = key(v),
                WGDEVICE_A_PUBLIC_KEY => d.public_key = key(v),
                WGDEVICE_A_LISTEN_PORT => d.listen_port = nl::ne16(v).unwrap_or(0),
                WGDEVICE_A_FWMARK => d.fwmark = nl::ne32(v).unwrap_or(0),
                WGDEVICE_A_PEERS => {
                    for (_, pv) in nl::attrs(v) {
                        let Some(peer) = parse_peer(pv) else { continue };
                        match d.peers.last_mut() {
                            Some(last) if last.public_key == peer.public_key => {
                                last.allowed_ips.extend(peer.allowed_ips);
                            }
                            _ => d.peers.push(peer),
                        }
                    }
                }
                _ => {}
            }
        }
    }
    d
}

fn wg_family(g: &mut Nl) -> io::Result<u16> {
    let mut m = Msg::new(GENL_ID_CTRL, 0, &[CTRL_CMD_GETFAMILY, 1, 0, 0]);
    m.str(CTRL_ATTR_FAMILY_NAME, "wireguard");
    let replies = match g.call(m) {
        Ok(r) => r,
        Err(e) if os_err(&e) == ENOENT => return Err(io::Error::other("WireGuard is not available in the kernel")),
        Err(e) => return Err(e),
    };
    replies
        .iter()
        .find_map(|r| {
            nl::attrs(r.payload.get(4..)?).find(|(k, _)| *k == CTRL_ATTR_FAMILY_ID).and_then(|(_, v)| nl::ne16(v))
        })
        .ok_or_else(|| io::Error::other("no id for the wireguard netlink family"))
}

fn get_device(g: &mut Nl, fam: u16, index: u32) -> io::Result<Device> {
    let mut m = Msg::new(fam, NLM_F_DUMP, &genl_header(WG_CMD_GET_DEVICE));
    m.u32(WGDEVICE_A_IFINDEX, index);
    let replies = g.call(m)?;
    Ok(parse_device(replies.iter().filter(|r| r.kind == fam).map(|r| r.payload.as_slice())))
}

/// A peer as wanted is the same as the device's.
fn same_peer(have: &Peer, want: &WgPeer) -> bool {
    let set = |v: &[IpNet]| v.iter().map(normal).collect::<HashSet<_>>();
    have.preshared_key == want.preshared_key.clone().filter(|k| k.bytes() != &[0; 32])
        && have.keepalive == want.keepalive.unwrap_or(0)
        && (want.endpoint.is_none() || have.endpoint == want.endpoint)
        && set(&have.allowed_ips) == set(&want.allowed_ips)
}

enum PeerOp<'a> {
    Remove(&'a WgKey),
    Set(&'a WgPeer),
}

fn put_op(m: &mut Msg, op: &PeerOp<'_>) {
    m.begin(0);
    match op {
        PeerOp::Remove(k) => {
            m.attr(WGPEER_A_PUBLIC_KEY, k.bytes()).u32(WGPEER_A_FLAGS, WGPEER_F_REMOVE_ME);
        }
        PeerOp::Set(p) => {
            m.attr(WGPEER_A_PUBLIC_KEY, p.public_key.bytes()).u32(WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
            let psk = p.preshared_key.as_ref().map(|k| *k.bytes()).unwrap_or([0; 32]);
            m.attr(WGPEER_A_PRESHARED_KEY, &psk);
            m.u16(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, p.keepalive.unwrap_or(0));
            if let Some(e) = &p.endpoint {
                m.attr(WGPEER_A_ENDPOINT, &sockaddr_bytes(e));
            }
            m.begin(WGPEER_A_ALLOWEDIPS);
            let mut seen = HashSet::new();
            for n in p.allowed_ips.iter().map(normal) {
                if !seen.insert(n) {
                    continue;
                }
                m.begin(0)
                    .u16(WGALLOWEDIP_A_FAMILY, family(&n.addr).into())
                    .attr(WGALLOWEDIP_A_IPADDR, &ip_bytes(&n.addr))
                    .u8(WGALLOWEDIP_A_CIDR_MASK, n.prefix)
                    .end();
            }
            m.end();
        }
    }
    m.end();
}

/// The set-device messages that bring `now` to `want` (none when nothing
/// differs): changed keys, port and fwmark, removed peers, new or changed
/// peers. Unchanged peers are not sent, so their sessions stay.
fn set_messages(fam: u16, index: u32, want: &WgInterface, fwmark: u32, now: &Device) -> Vec<Msg> {
    let start = || {
        let mut m = Msg::new(fam, 0, &genl_header(WG_CMD_SET_DEVICE));
        m.u32(WGDEVICE_A_IFINDEX, index);
        m
    };
    let mut m = start();
    let mut dirty = false;
    if now.private_key.as_ref() != Some(&want.private_key) {
        m.attr(WGDEVICE_A_PRIVATE_KEY, want.private_key.bytes());
        dirty = true;
    }
    if let Some(p) = want.listen_port
        && p != now.listen_port
    {
        m.u16(WGDEVICE_A_LISTEN_PORT, p);
        dirty = true;
    }
    if fwmark != now.fwmark {
        m.u32(WGDEVICE_A_FWMARK, fwmark);
        dirty = true;
    }
    let wanted: HashSet<&[u8; 32]> = want.peers.iter().map(|p| p.public_key.bytes()).collect();
    let current: HashMap<&[u8; 32], &Peer> = now.peers.iter().map(|p| (p.public_key.bytes(), p)).collect();
    let mut ops: Vec<PeerOp<'_>> = now
        .peers
        .iter()
        .filter(|p| !wanted.contains(p.public_key.bytes()))
        .map(|p| PeerOp::Remove(&p.public_key))
        .collect();
    ops.extend(
        want.peers
            .iter()
            .filter(|p| !current.get(p.public_key.bytes()).is_some_and(|h| same_peer(h, p)))
            .map(PeerOp::Set),
    );
    let mut out = Vec::new();
    if ops.is_empty() {
        if dirty {
            out.push(m);
        }
        return out;
    }
    m.begin(WGDEVICE_A_PEERS);
    for (i, op) in ops.iter().enumerate() {
        put_op(&mut m, op);
        if m.size() > CHUNK && i + 1 < ops.len() {
            m.end();
            out.push(std::mem::replace(&mut m, start()));
            m.begin(WGDEVICE_A_PEERS);
        }
    }
    m.end();
    out.push(m);
    out
}

// --- DNS -----------------------------------------------------------------------

fn resolvectl(args: &[String]) -> Result<(), String> {
    let out = Command::new(RESOLVECTL)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .map_err(|e| format!("resolvectl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "resolvectl {}: {}",
            args.first().map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// DNS servers of the link, as wg-quick sets them through resolvconf: the
/// servers, and the link as the route for every domain.
fn set_dns(name: &str, dns: &[IpAddr], before: &[IpAddr], fresh: bool) -> Result<bool, String> {
    if !fresh && dns == before {
        return Ok(false);
    }
    if dns.is_empty() {
        if fresh || before.is_empty() {
            return Ok(false);
        }
        resolvectl(&["revert".into(), name.into()])?;
        return Ok(true);
    }
    let mut args = vec!["dns".to_string(), name.to_string()];
    args.extend(dns.iter().map(IpAddr::to_string));
    resolvectl(&args)?;
    resolvectl(&["domain".into(), name.into(), "~.".into()])?;
    Ok(true)
}

// --- One interface ---------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Created,
    Updated,
    Unchanged,
}

struct Ctx<'a> {
    rt: &'a mut Nl,
    g: &'a mut Nl,
    fam: u16,
}

fn apply_iface(
    cx: &mut Ctx<'_>,
    want: &WgInterface,
    slot: u32,
    existing: Option<&Link>,
    managed: bool,
    dns_before: &[IpAddr],
) -> Result<Outcome, String> {
    let e = |what: &str| {
        let name = want.name.clone();
        let what = what.to_string();
        move |err: io::Error| format!("{name}: {what}: {err}")
    };
    let mut created = false;
    let link = match existing {
        Some(l) if !l.is_wireguard() => {
            return Err(format!("{}: exists and is not a WireGuard interface", want.name));
        }
        Some(l) if managed => l.clone(),
        other => {
            // a leftover of wg-quick or of a lost state: made again from scratch
            if let Some(l) = other {
                delete_link(cx.rt, l.index).map_err(e("removing the old interface"))?;
            }
            create_link(cx.rt, &want.name, want.mtu).map_err(e("creating"))?;
            created = true;
            link(cx.rt, &want.name)
                .map_err(e("reading"))?
                .ok_or_else(|| format!("{}: gone right after its creation", want.name))?
        }
    };
    let index = link.index;
    let table = POLICY_TABLE_BASE + slot;
    let fwmark = if has_default(want) { table } else { 0 };
    let mut changed = created;

    let now = get_device(cx.g, cx.fam, index).map_err(e("reading the device"))?;
    for m in set_messages(cx.fam, index, want, fwmark, &now) {
        cx.g.call(m).map_err(e("configuring the device"))?;
        changed = true;
    }
    if let Some(mtu) = want.mtu
        && u32::from(mtu) != link.mtu
        && !created
    {
        set_link(cx.rt, index, link.up, Some(mtu.into())).map_err(e("setting the MTU"))?;
        changed = true;
    }

    let have = addresses(cx.rt, index).map_err(e("reading addresses"))?;
    for a in have.iter().filter(|a| !want.addresses.contains(a)) {
        tolerate(cx.rt.call(addr_msg(RTM_DELADDR, 0, index, a)), &[ENOENT, 99]).map_err(e("removing an address"))?;
        changed = true;
    }
    for a in want.addresses.iter().filter(|a| !have.contains(a)) {
        tolerate(cx.rt.call(addr_msg(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, index, a)), &[EEXIST])
            .map_err(e("adding an address"))?;
        changed = true;
    }
    if !link.up || created {
        set_link(cx.rt, index, true, None).map_err(e("bringing it up"))?;
        changed = true;
    }

    let wanted = wanted_routes(want, table);
    let have = routes(cx.rt, index).map_err(e("reading routes"))?;
    for r in have.iter().filter(|r| !wanted.contains(r)) {
        tolerate(cx.rt.call(route_msg(RTM_DELROUTE, 0, index, r)), &[ENOENT, ESRCH]).map_err(e("removing a route"))?;
        changed = true;
    }
    for r in wanted.iter().filter(|r| !have.contains(r)) {
        // EEXIST: the kernel's own route of an address prefix, or another's
        tolerate(cx.rt.call(route_msg(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, index, r)), &[EEXIST])
            .map_err(e("adding a route"))?;
        changed = true;
    }

    if set_dns(&want.name, &want.dns, dns_before, created).map_err(|err| format!("{}: {err}", want.name))? {
        changed = true;
    }
    Ok(if created {
        Outcome::Created
    } else if changed {
        Outcome::Updated
    } else {
        Outcome::Unchanged
    })
}

// --- The whole set ----------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IfaceState {
    slot: u32,
    #[serde(default)]
    dns: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    /// The interfaces madmind manages, by name.
    #[serde(default)]
    interfaces: BTreeMap<String, IfaceState>,
    /// The last set applied, applied again at start.
    #[serde(default)]
    spec: Option<WgApply>,
}

fn free_slot(state: &State) -> Option<u32> {
    let used: HashSet<u32> = state.interfaces.values().map(|s| s.slot).collect();
    (0..MAX_INTERFACES as u32).find(|s| !used.contains(s))
}

fn error(reply: &mut WgApplyReply, interface: &str, error: String) {
    reply.errors.push(WgIfaceError { interface: interface.to_string(), error });
}

fn apply_blocking(state: &mut State, spec: &WgApply) -> WgApplyReply {
    let mut reply = WgApplyReply::default();
    let mut rt = match Nl::new(NETLINK_ROUTE) {
        Ok(s) => s,
        Err(err) => {
            error(&mut reply, "*", format!("rtnetlink: {err}"));
            return reply;
        }
    };
    let links = match links(&mut rt) {
        Ok(l) => l,
        Err(err) => {
            error(&mut reply, "*", format!("reading the interfaces: {err}"));
            return reply;
        }
    };

    let wanted: HashSet<&str> = spec.interfaces.iter().map(|i| i.name.as_str()).collect();
    let gone: Vec<String> = state.interfaces.keys().filter(|n| !wanted.contains(n.as_str())).cloned().collect();
    for name in gone {
        if let Some(l) = links.get(&name).filter(|l| l.is_wireguard())
            && let Err(err) = delete_link(&mut rt, l.index)
        {
            error(&mut reply, &name, format!("removing: {err}"));
            continue;
        }
        state.interfaces.remove(&name);
        reply.removed.push(name);
    }

    if !spec.interfaces.is_empty() {
        let genl = Nl::new(NETLINK_GENERIC).and_then(|mut g| wg_family(&mut g).map(|f| (g, f)));
        match genl {
            Err(err) => {
                for i in &spec.interfaces {
                    error(&mut reply, &i.name, err.to_string());
                }
            }
            Ok((mut g, fam)) => {
                let mut cx = Ctx { rt: &mut rt, g: &mut g, fam };
                for want in &spec.interfaces {
                    let managed = state.interfaces.contains_key(&want.name);
                    if !managed {
                        let Some(slot) = free_slot(state) else {
                            error(&mut reply, &want.name, "no free routing table".into());
                            continue;
                        };
                        state.interfaces.insert(want.name.clone(), IfaceState { slot, dns: Vec::new() });
                    }
                    let Some(st) = state.interfaces.get(&want.name).cloned() else { continue };
                    match apply_iface(&mut cx, want, st.slot, links.get(&want.name), managed, &st.dns) {
                        Ok(outcome) => {
                            if let Some(s) = state.interfaces.get_mut(&want.name) {
                                s.dns = want.dns.clone();
                            }
                            match outcome {
                                Outcome::Created => reply.created.push(want.name.clone()),
                                Outcome::Updated => reply.updated.push(want.name.clone()),
                                Outcome::Unchanged => {}
                            }
                        }
                        Err(err) => {
                            // a link that is not ours was never managed
                            if !managed && links.get(&want.name).is_some_and(|l| !l.is_wireguard()) {
                                state.interfaces.remove(&want.name);
                            }
                            error(&mut reply, &want.name, err);
                        }
                    }
                }
            }
        }
    }

    if let Err(err) = reconcile_rules(&mut rt, &wanted_rules(spec, &state.interfaces)) {
        error(&mut reply, "*", format!("policy routing rules: {err}"));
    }
    let default_v4 = spec.interfaces.iter().any(|i| i.routes.iter().any(|r| r.is_default() && r.addr.is_ipv4()));
    if default_v4 && std::fs::read_to_string(SRC_VALID_MARK).map(|s| s.trim() != "1").unwrap_or(true) {
        // as wg-quick: reverse-path checks see the tunnel's fwmark
        if let Err(err) = std::fs::write(SRC_VALID_MARK, "1\n") {
            warn!("{SRC_VALID_MARK}: {err}");
        }
    }
    reply
}

fn status_blocking(state: &State) -> io::Result<WgStatusReply> {
    let mut rt = Nl::new(NETLINK_ROUTE)?;
    let links = links(&mut rt)?;
    let managed: Vec<&Link> =
        state.interfaces.keys().filter_map(|n| links.get(n)).filter(|l| l.is_wireguard()).collect();
    let mut out = WgStatusReply::default();
    if managed.is_empty() {
        return Ok(out);
    }
    let mut g = Nl::new(NETLINK_GENERIC)?;
    let fam = wg_family(&mut g)?;
    for l in managed {
        let d = get_device(&mut g, fam, l.index)?;
        out.interfaces.push(WgIfaceStatus {
            name: l.name.clone(),
            up: l.up,
            public_key: d.public_key,
            listen_port: (d.listen_port != 0).then_some(d.listen_port),
            peers: d
                .peers
                .into_iter()
                .map(|p| WgPeerStatus {
                    public_key: p.public_key,
                    endpoint: p.endpoint.map(|e| e.to_string()),
                    allowed_ips: p.allowed_ips,
                    last_handshake: p.last_handshake,
                    rx_bytes: p.rx,
                    tx_bytes: p.tx,
                    keepalive: (p.keepalive != 0).then_some(p.keepalive),
                })
                .collect(),
        });
    }
    Ok(out)
}

fn load(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(b) => crate::vault::open_state(&b)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
                warn!("{}: unreadable ({e}), starting with no WireGuard interface", path.display());
                State::default()
            }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
        Err(e) => {
            warn!("{}: {e}", path.display());
            State::default()
        }
    }
}

fn save(path: &Path, state: &State) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&crate::vault::seal_state(&serde_json::to_vec(state).map_err(io::Error::other)?)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// WireGuard as madmind keeps it: one apply at a time.
pub struct Wg {
    path: PathBuf,
    state: Mutex<State>,
}

impl Wg {
    pub fn new(path: PathBuf) -> Self {
        let state = load(&path);
        Self { path, state: Mutex::new(state) }
    }

    /// The last set again (at start: after a reboot nothing is there).
    pub async fn start(&self) {
        let spec = self.state.lock().await.spec.clone();
        if let Some(spec) = spec.filter(|s| !s.interfaces.is_empty()) {
            match self.apply(spec).await {
                Ok(r) if r.errors.is_empty() => {}
                Ok(r) => {
                    for e in r.errors {
                        warn!(interface = %e.interface, "wireguard: {}", e.error);
                    }
                }
                Err(e) => warn!("wireguard: {e}"),
            }
        }
    }

    pub async fn apply(&self, spec: WgApply) -> Result<WgApplyReply, String> {
        let mut guard = self.state.lock().await;
        let mut st = guard.clone();
        let (st, mut reply) = tokio::task::spawn_blocking(move || {
            let reply = apply_blocking(&mut st, &spec);
            st.spec = Some(spec);
            (st, reply)
        })
        .await
        .map_err(|e| format!("wireguard apply: {e}"))?;
        if let Err(e) = save(&self.path, &st) {
            error(&mut reply, "*", format!("{}: {e}", self.path.display()));
        }
        *guard = st;
        if !(reply.created.is_empty() && reply.updated.is_empty() && reply.removed.is_empty()) {
            info!(created = ?reply.created, updated = ?reply.updated, removed = ?reply.removed, "wireguard applied");
        }
        Ok(reply)
    }

    pub async fn status(&self) -> Result<WgStatusReply, String> {
        let st = self.state.lock().await.clone();
        tokio::task::spawn_blocking(move || status_blocking(&st))
            .await
            .map_err(|e| format!("wireguard status: {e}"))?
            .map_err(|e| format!("wireguard status: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: u8) -> WgKey {
        WgKey::from_bytes([b; 32])
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn iface(peers: Vec<WgPeer>) -> WgInterface {
        WgInterface {
            name: "wg0".into(),
            private_key: k(1),
            listen_port: Some(51820),
            addresses: vec![net("10.8.0.1/24")],
            mtu: None,
            peers,
            routes: vec![],
            dns: vec![],
        }
    }

    fn peer(b: u8, ips: &[&str]) -> WgPeer {
        WgPeer {
            public_key: k(b),
            preshared_key: None,
            endpoint: None,
            allowed_ips: ips.iter().map(|s| net(s)).collect(),
            keepalive: None,
        }
    }

    /// The device a set message would leave behind, read back with the
    /// get-device parser (same attribute layout).
    fn read_back(msgs: Vec<Msg>) -> (Vec<Device>, Vec<Vec<u32>>) {
        let bufs: Vec<Vec<u8>> = msgs.into_iter().map(|m| m.finish(1)).collect();
        let mut flags = Vec::new();
        let devs = bufs
            .iter()
            .map(|b| {
                let body = &b[nl::NLMSG_HDRLEN..];
                let mut f = Vec::new();
                for (k, v) in nl::attrs(&body[4..]) {
                    if k == WGDEVICE_A_PEERS {
                        for (_, p) in nl::attrs(v) {
                            for (k2, v2) in nl::attrs(p) {
                                if k2 == WGPEER_A_FLAGS {
                                    f.push(nl::ne32(v2).unwrap_or(0));
                                }
                            }
                        }
                    }
                }
                flags.push(f);
                parse_device(std::iter::once(body))
            })
            .collect();
        (devs, flags)
    }

    #[test]
    fn fresh_device_gets_everything() {
        let want = iface(vec![peer(2, &["10.8.0.2/32", "192.168.5.7/24"])]);
        let (devs, flags) = read_back(set_messages(21, 7, &want, 0, &Device::default()));
        assert_eq!(devs.len(), 1);
        let d = &devs[0];
        assert_eq!(d.private_key, Some(k(1)));
        assert_eq!(d.listen_port, 51820);
        assert_eq!(d.peers.len(), 1);
        // host bits cleared, as the kernel keeps them
        assert_eq!(d.peers[0].allowed_ips, vec![net("10.8.0.2/32"), net("192.168.5.0/24")]);
        assert_eq!(flags, vec![vec![WGPEER_F_REPLACE_ALLOWEDIPS]]);
    }

    #[test]
    fn unchanged_device_sends_nothing_and_diff_is_minimal() {
        let want = iface(vec![peer(2, &["10.8.0.2/32"]), peer(3, &["10.8.0.3/32"])]);
        let now = Device {
            private_key: Some(k(1)),
            public_key: Some(k(9)),
            listen_port: 51820,
            fwmark: 0,
            peers: vec![
                Peer {
                    public_key: k(2),
                    preshared_key: None,
                    endpoint: Some("198.51.100.4:40000".parse().unwrap_or_else(|e| panic!("{e}"))),
                    allowed_ips: vec![net("10.8.0.2/32")],
                    keepalive: 0,
                    last_handshake: 5,
                    rx: 1,
                    tx: 1,
                },
                Peer {
                    public_key: k(3),
                    preshared_key: None,
                    endpoint: None,
                    allowed_ips: vec![net("10.8.0.3/32")],
                    keepalive: 0,
                    last_handshake: 0,
                    rx: 0,
                    tx: 0,
                },
            ],
        };
        // a roaming endpoint the spec does not name is not a difference
        assert!(set_messages(21, 7, &want, 0, &now).is_empty());
        // peer 3 removed, peer 4 added, peer 2 untouched
        let want = iface(vec![peer(2, &["10.8.0.2/32"]), peer(4, &["10.8.0.4/32"])]);
        let (devs, flags) = read_back(set_messages(21, 7, &want, 0, &now));
        let keys: Vec<_> = devs[0].peers.iter().map(|p| p.public_key.clone()).collect();
        assert_eq!(keys, vec![k(3), k(4)]);
        assert_eq!(flags, vec![vec![WGPEER_F_REMOVE_ME, WGPEER_F_REPLACE_ALLOWEDIPS]]);
        assert_eq!(devs[0].private_key, None); // key unchanged: not sent
    }

    #[test]
    fn many_peers_are_chunked() {
        let peers: Vec<WgPeer> = (0..2000u32)
            .map(|i| {
                let mut b = [0u8; 32];
                b[..4].copy_from_slice(&i.to_be_bytes());
                b[31] = 1;
                WgPeer {
                    public_key: WgKey::from_bytes(b),
                    preshared_key: Some(k(7)),
                    endpoint: None,
                    allowed_ips: vec![net(&format!("10.{}.{}.0/24", i / 256, i % 256))],
                    keepalive: Some(25),
                }
            })
            .collect();
        let msgs = set_messages(21, 7, &iface(peers), 0, &Device::default());
        assert!(msgs.len() > 1);
        assert!(msgs.iter().all(|m| m.size() <= CHUNK + 512));
        let (devs, _) = read_back(msgs);
        assert_eq!(devs.iter().map(|d| d.peers.len()).sum::<usize>(), 2000);
        assert!(devs.iter().flat_map(|d| &d.peers).all(|p| p.keepalive == 25 && p.preshared_key == Some(k(7))));
        // device attributes only in the first message
        assert_eq!(devs[0].private_key, Some(k(1)));
        assert!(devs[1..].iter().all(|d| d.private_key.is_none()));
    }

    #[test]
    fn continued_peer_joins_allowed_ips() {
        let mut a = Msg::new(21, 0, &genl_header(0));
        a.begin(WGDEVICE_A_PEERS);
        put_op(&mut a, &PeerOp::Set(&peer(2, &["10.0.0.0/24"])));
        a.end();
        let mut b = Msg::new(21, 0, &genl_header(0));
        b.begin(WGDEVICE_A_PEERS);
        put_op(&mut b, &PeerOp::Set(&peer(2, &["10.0.1.0/24"])));
        put_op(&mut b, &PeerOp::Set(&peer(3, &["10.0.2.0/24"])));
        b.end();
        let (a, b) = (a.finish(1), b.finish(1));
        let d = parse_device([&a[nl::NLMSG_HDRLEN..], &b[nl::NLMSG_HDRLEN..]].into_iter());
        assert_eq!(d.peers.len(), 2);
        assert_eq!(d.peers[0].allowed_ips, vec![net("10.0.0.0/24"), net("10.0.1.0/24")]);
    }

    #[test]
    fn endpoints_round_trip() {
        for s in ["203.0.113.9:51820", "[2001:db8::1]:443"] {
            let a: SocketAddr = s.parse().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(sockaddr(&sockaddr_bytes(&a)), Some(a));
        }
        assert_eq!(sockaddr(&[0; 16]), None);
    }

    #[test]
    fn routes_and_rules() {
        let mut want = iface(vec![]);
        want.routes = vec![net("0.0.0.0/0"), net("192.168.10.7/24"), net("192.168.10.0/24"), net("::/0")];
        let r = wanted_routes(&want, 51823);
        assert_eq!(r.len(), 3);
        assert!(r.contains(&Route { dst: unspecified(AF_INET), prefix: 0, table: 51823 }));
        assert!(r.contains(&Route {
            dst: "192.168.10.0".parse().unwrap_or_else(|e| panic!("{e}")),
            prefix: 24,
            table: 254
        }));
        // a route message reads back as the same route
        for route in &r {
            let b = route_msg(RTM_NEWROUTE, 0, 9, route).finish(1);
            assert_eq!(parse_route(&b[nl::NLMSG_HDRLEN..]), Some((9, *route)));
        }

        let mut slots = BTreeMap::new();
        slots.insert("wg0".to_string(), IfaceState { slot: 3, dns: vec![] });
        let spec = WgApply { interfaces: vec![want] };
        let rules = wanted_rules(&spec, &slots);
        assert_eq!(rules.len(), 4); // per family: suppress + not-fwmark
        for rule in &rules {
            assert!(rule.ours());
            let b = rule_msg(RTM_NEWRULE, 0, rule).finish(1);
            assert_eq!(parse_rule(&b[nl::NLMSG_HDRLEN..]).as_ref(), Some(rule));
        }
        assert!(rules.iter().any(|r| r.invert && r.fwmark == 51823 && r.table == 51823 && r.priority == 31004));
        // no default route, no rule; a foreign rule is not ours
        assert!(wanted_rules(&WgApply { interfaces: vec![iface(vec![])] }, &slots).is_empty());
        let foreign = Rule { family: AF_INET, priority: 100, table: 100, fwmark: 0, invert: false, suppress: None };
        assert!(!foreign.ours());
        // wg-quick's leftover toward table 51820 is ours to remove
        assert!(Rule { priority: 32765, table: 51820, ..foreign }.ours());
    }

    #[test]
    fn links_and_addresses_parse() {
        let mut m = Msg::new(RTM_NEWLINK, 0, &ifinfo(12, IFF_UP, 0));
        m.str(IFLA_IFNAME, "wg3").u32(IFLA_MTU, 1420).begin(IFLA_LINKINFO).str(IFLA_INFO_KIND, "wireguard").end();
        let b = m.finish(1);
        let l = parse_link(&b[nl::NLMSG_HDRLEN..]).unwrap_or_else(|| panic!("no link"));
        assert_eq!((l.index, l.name.as_str(), l.up, l.mtu, l.is_wireguard()), (12, "wg3", true, 1420, true));
        for n in ["10.8.0.1/24", "fd00::1/64"] {
            let b = addr_msg(RTM_NEWADDR, 0, 12, &net(n)).finish(1);
            assert_eq!(parse_addr(&b[nl::NLMSG_HDRLEN..]), Some((12, net(n))));
        }
    }

    #[test]
    fn state_keeps_slots() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("wg.json");
        let mut st = State::default();
        st.interfaces.insert("wg0".into(), IfaceState { slot: 0, dns: vec![] });
        st.interfaces.insert("wg1".into(), IfaceState { slot: 2, dns: vec![] });
        assert_eq!(free_slot(&st), Some(1));
        st.spec = Some(WgApply { interfaces: vec![iface(vec![])] });
        save(&path, &st).unwrap_or_else(|e| panic!("{e}"));
        let mode = std::fs::metadata(&path).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let back = load(&path);
        assert_eq!(back.interfaces.get("wg1").map(|s| s.slot), Some(2));
        assert_eq!(back.spec, st.spec);
    }
}
