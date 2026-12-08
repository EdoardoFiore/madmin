//! What madmind sees change, as events (`events`): interfaces up/down,
//! WireGuard peers with or without a recent handshake, OpenVPN clients
//! connected/disconnected and client instances up/down, IPsec SAs
//! established/gone/rekeyed, DHCP leases new/renewed/expired.
//!
//! Each pass reads the state the status calls read and compares it with the
//! previous pass; the first pass only takes the picture (no event for what
//! was already there when madmind started).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use madmind_api::dhcp::DhcpLease;
use madmind_api::ipsec::IpsecStatusReply;
use madmind_api::openvpn::OvpnStatusReply;
use madmind_api::wireguard::WgStatusReply;

use crate::events::{self, Level, data};

pub const INTERVAL: Duration = Duration::from_secs(10);
/// DHCP leases are read every this many passes (a lease list can be long).
const LEASE_EVERY: u32 = 3;
/// A WireGuard peer counts as connected this long after a handshake
/// (WireGuard rekeys every 2 minutes while traffic flows).
pub const WG_FRESH_S: u64 = 180;

/// One picture of what is watched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Interface → operstate is up.
    pub links: BTreeMap<String, bool>,
    /// (interface, peer public key) → endpoint, for peers with a fresh handshake.
    pub wg: BTreeMap<(String, String), String>,
    /// (instance, common name) → (real address, virtual address).
    pub ovpn: BTreeMap<(String, String), (String, String)>,
    /// Client instances connected upstream → tunnel address.
    pub ovpn_up: BTreeMap<String, String>,
    /// IPsec connection → (IKE SA unique id, remote host), established ones.
    pub ipsec: BTreeMap<String, (String, String)>,
    /// DHCP lease address → (hardware address, hostname, cltt); None: not read this pass.
    pub leases: Option<BTreeMap<String, (String, String, u64)>>,
}

pub fn links_in(net: &Path) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let Ok(dir) = std::fs::read_dir(net) else { return out };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let state = std::fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
        // "unknown": tun and wg devices that are up report no carrier state
        let up = matches!(state.trim(), "up" | "unknown");
        out.insert(name, up);
    }
    out
}

pub fn wg_in(st: &WgStatusReply, now: u64) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for i in &st.interfaces {
        for p in &i.peers {
            if p.last_handshake > 0 && now.saturating_sub(p.last_handshake) < WG_FRESH_S {
                out.insert(
                    (i.name.clone(), String::from(p.public_key.clone())),
                    p.endpoint.clone().unwrap_or_default(),
                );
            }
        }
    }
    out
}

type OvpnPicture = (BTreeMap<(String, String), (String, String)>, BTreeMap<String, String>);

pub fn ovpn_in(st: &OvpnStatusReply) -> OvpnPicture {
    let mut clients = BTreeMap::new();
    let mut up = BTreeMap::new();
    for i in &st.instances {
        for c in &i.connected {
            clients.insert((i.id.clone(), c.common_name.clone()), (c.real_address.clone(), c.virtual_address.clone()));
        }
        if i.state == "CONNECTED" {
            up.insert(i.id.clone(), i.tunnel_ip.clone().unwrap_or_default());
        }
    }
    (clients, up)
}

pub fn ipsec_in(st: &IpsecStatusReply) -> BTreeMap<String, (String, String)> {
    st.sas
        .iter()
        .filter(|s| s.state == "ESTABLISHED")
        .map(|s| (s.name.clone(), (s.uniqueid.clone(), s.remote_host.clone())))
        .collect()
}

pub fn leases_in(leases: &[DhcpLease]) -> BTreeMap<String, (String, String, u64)> {
    leases
        .iter()
        .filter(|l| l.state == 0)
        .map(|l| (l.ip.clone(), (l.hw_address.clone(), l.hostname.clone(), l.cltt)))
        .collect()
}

/// An event to record: (module or None for system, level, kind, object, message, data).
pub type Change = (Option<&'static str>, Level, &'static str, String, String, BTreeMap<String, String>);

fn keys<K: Ord + Clone, V>(m: &BTreeMap<K, V>) -> BTreeSet<K> {
    m.keys().cloned().collect()
}

/// The changes from one picture to the next.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::new();
    for (name, up) in &new.links {
        if let Some(was) = old.links.get(name)
            && was != up
        {
            let (kind, level, word) =
                if *up { ("net.link_up", Level::Info, "up") } else { ("net.link_down", Level::Warning, "down") };
            out.push((
                None,
                level,
                kind,
                name.clone(),
                format!("interface {name} {word}"),
                data([("interface", name)]),
            ));
        }
    }
    let (o, n) = (keys(&old.wg), keys(&new.wg));
    for (iface, key) in n.difference(&o) {
        let ep = new.wg.get(&(iface.clone(), key.clone())).cloned().unwrap_or_default();
        out.push((
            Some("wireguard"),
            Level::Info,
            "wireguard.peer_up",
            iface.clone(),
            format!("{iface}: peer {key} connected from {ep}"),
            data([("interface", iface), ("public_key", key), ("endpoint", &ep)]),
        ));
    }
    for (iface, key) in o.difference(&n) {
        out.push((
            Some("wireguard"),
            Level::Info,
            "wireguard.peer_down",
            iface.clone(),
            format!("{iface}: peer {key} without a handshake for {WG_FRESH_S}s"),
            data([("interface", iface), ("public_key", key)]),
        ));
    }
    let (o, n) = (keys(&old.ovpn), keys(&new.ovpn));
    for (id, cn) in n.difference(&o) {
        let (real, virt) = new.ovpn.get(&(id.clone(), cn.clone())).cloned().unwrap_or_default();
        out.push((
            Some("openvpn"),
            Level::Info,
            "openvpn.client_connected",
            id.clone(),
            format!("{id}: client {cn} connected from {real}, address {virt}"),
            data([("instance", id), ("common_name", cn), ("real_address", &real), ("virtual_address", &virt)]),
        ));
    }
    for (id, cn) in o.difference(&n) {
        out.push((
            Some("openvpn"),
            Level::Info,
            "openvpn.client_disconnected",
            id.clone(),
            format!("{id}: client {cn} disconnected"),
            data([("instance", id), ("common_name", cn)]),
        ));
    }
    for (id, ip) in &new.ovpn_up {
        if !old.ovpn_up.contains_key(id) {
            out.push((
                Some("openvpn"),
                Level::Info,
                "openvpn.upstream_connected",
                id.clone(),
                format!("{id}: connected to the server, address {ip}"),
                data([("instance", id), ("tunnel_ip", ip)]),
            ));
        }
    }
    for id in old.ovpn_up.keys() {
        if !new.ovpn_up.contains_key(id) {
            out.push((
                Some("openvpn"),
                Level::Warning,
                "openvpn.upstream_disconnected",
                id.clone(),
                format!("{id}: not connected to the server"),
                data([("instance", id)]),
            ));
        }
    }
    for (name, (uid, remote)) in &new.ipsec {
        match old.ipsec.get(name) {
            None => out.push((
                Some("strongswan"),
                Level::Info,
                "ipsec.sa_up",
                name.clone(),
                format!("{name}: IKE SA established with {remote}"),
                data([("connection", name), ("remote_host", remote)]),
            )),
            Some((old_uid, _)) if old_uid != uid => out.push((
                Some("strongswan"),
                Level::Info,
                "ipsec.sa_rekeyed",
                name.clone(),
                format!("{name}: IKE SA renewed with {remote}"),
                data([("connection", name), ("remote_host", remote)]),
            )),
            Some(_) => {}
        }
    }
    for (name, (_, remote)) in &old.ipsec {
        if !new.ipsec.contains_key(name) {
            out.push((
                Some("strongswan"),
                Level::Warning,
                "ipsec.sa_down",
                name.clone(),
                format!("{name}: IKE SA with {remote} closed"),
                data([("connection", name), ("remote_host", remote)]),
            ));
        }
    }
    if let (Some(old_l), Some(new_l)) = (&old.leases, &new.leases) {
        for (ip, (hw, host, cltt)) in new_l {
            let (kind, word) = match old_l.get(ip) {
                Some((old_hw, _, old_cltt)) if old_hw == hw => {
                    if cltt <= old_cltt {
                        continue;
                    }
                    ("dhcp.lease_renewed", "renewed")
                }
                _ => ("dhcp.lease_new", "assigned"),
            };
            out.push((
                Some("dhcp"),
                Level::Info,
                kind,
                ip.clone(),
                format!("lease {ip} {word} to {hw} {host}").trim_end().to_string(),
                data([("ip", ip), ("hw_address", hw), ("hostname", host)]),
            ));
        }
        for (ip, (hw, host, _)) in old_l {
            if !new_l.contains_key(ip) {
                out.push((
                    Some("dhcp"),
                    Level::Info,
                    "dhcp.lease_expired",
                    ip.clone(),
                    format!("lease {ip} of {hw} ended"),
                    data([("ip", ip), ("hw_address", hw), ("hostname", host)]),
                ));
            }
        }
    }
    out
}

pub struct Monitor {
    pub net: PathBuf,
    pub svc: crate::server::Services,
}

impl Monitor {
    async fn snapshot(&self, with_leases: bool) -> Snapshot {
        let net = self.net.clone();
        let links = tokio::task::spawn_blocking(move || links_in(&net)).await.unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let wg = self.svc.wg.status().await.map(|s| wg_in(&s, now)).unwrap_or_default();
        let (ovpn, ovpn_up) = ovpn_in(&self.svc.ovpn.status().await);
        let ipsec = ipsec_in(&self.svc.ipsec.status().await);
        let leases = if with_leases {
            Some(self.svc.dhcp.leases().await.map(|r| leases_in(&r.leases)).unwrap_or_default())
        } else {
            None
        };
        Snapshot { links, wg, ovpn, ovpn_up, ipsec, leases }
    }

    pub async fn run(self: Arc<Self>) {
        let mut last = self.snapshot(true).await;
        let mut pass = 0u32;
        let mut tick = tokio::time::interval(INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            pass = pass.wrapping_add(1);
            let mut now = self.snapshot(pass.is_multiple_of(LEASE_EVERY)).await;
            for (module, level, kind, object, message, d) in diff(&last, &now) {
                match module {
                    Some(m) => events::module(m, level, kind, Some(&object), message, d),
                    None => events::system(level, kind, Some(&object), message, d),
                }
            }
            // the leases of the last pass that read them
            if now.leases.is_none() {
                now.leases = last.leases.take();
            }
            last = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(c: &[Change]) -> Vec<&str> {
        c.iter().map(|x| x.2).collect()
    }

    #[test]
    fn first_picture_is_quiet_then_changes() {
        let a = Snapshot::default();
        let mut b = Snapshot::default();
        b.links.insert("eth0".into(), true);
        // an interface that appears is not an event (no previous state)
        assert!(diff(&a, &b).is_empty());
        let mut c = b.clone();
        c.links.insert("eth0".into(), false);
        assert_eq!(kinds(&diff(&b, &c)), ["net.link_down"]);
        assert_eq!(kinds(&diff(&c, &b)), ["net.link_up"]);
    }

    #[test]
    fn vpn_changes() {
        let mut a = Snapshot::default();
        a.wg.insert(("wg0".into(), "K1".into()), "1.2.3.4:51820".into());
        a.ovpn.insert(("office".into(), "alice".into()), ("1.2.3.4:1194".into(), "10.8.0.2".into()));
        a.ipsec.insert("madmin_0123abcd".into(), ("1".into(), "5.6.7.8".into()));
        a.ovpn_up.insert("up".into(), "10.9.0.2".into());
        let mut b = Snapshot::default();
        b.wg.insert(("wg0".into(), "K2".into()), String::new());
        b.ovpn.insert(("office".into(), "bob".into()), ("1.2.3.5:1194".into(), "10.8.0.3".into()));
        b.ipsec.insert("madmin_0123abcd".into(), ("2".into(), "5.6.7.8".into()));
        let changes = diff(&a, &b);
        let k = kinds(&changes);
        for want in [
            "wireguard.peer_up",
            "wireguard.peer_down",
            "openvpn.client_connected",
            "openvpn.client_disconnected",
            "openvpn.upstream_disconnected",
            "ipsec.sa_rekeyed",
        ] {
            assert!(k.contains(&want), "{want} missing in {k:?}");
        }
        let mut c = b.clone();
        c.ipsec.clear();
        assert_eq!(kinds(&diff(&b, &c)), ["ipsec.sa_down"]);
        assert_eq!(kinds(&diff(&c, &b)), ["ipsec.sa_up"]);
        assert!(diff(&b, &b).is_empty());
    }

    #[test]
    fn leases() {
        let one = |hw: &str, cltt| -> BTreeMap<String, (String, String, u64)> {
            [("192.168.1.10".to_string(), (hw.to_string(), "pc".to_string(), cltt))].into_iter().collect()
        };
        let a = Snapshot { leases: Some(BTreeMap::new()), ..Default::default() };
        let b = Snapshot { leases: Some(one("aa", 100)), ..Default::default() };
        let c = Snapshot { leases: Some(one("aa", 200)), ..Default::default() };
        let d = Snapshot { leases: Some(one("bb", 200)), ..Default::default() };
        assert_eq!(kinds(&diff(&a, &b)), ["dhcp.lease_new"]);
        assert_eq!(kinds(&diff(&b, &c)), ["dhcp.lease_renewed"]);
        assert!(diff(&c, &c).is_empty());
        assert_eq!(kinds(&diff(&c, &d)), ["dhcp.lease_new"]);
        assert_eq!(kinds(&diff(&b, &a)), ["dhcp.lease_expired"]);
        // a pass that did not read the leases says nothing about them
        assert!(diff(&b, &Snapshot::default()).is_empty());
    }

    #[test]
    fn links_from_sysfs() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for (name, state) in [("eth0", "up"), ("eth1", "down"), ("wg0", "unknown"), ("lo", "unknown")] {
            std::fs::create_dir(dir.path().join(name)).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(dir.path().join(name).join("operstate"), format!("{state}\n"))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let l = links_in(dir.path());
        assert_eq!(l.len(), 3);
        assert_eq!((l["eth0"], l["eth1"], l["wg0"]), (true, false, true));
    }
}
