//! What the loaded ruleset decides about a connection's first packet.
//!
//! A tracked connection is judged as if its original direction sent a NEW
//! packet now: destination NAT in the prerouting chain, then the routing
//! decision (to this machine: input; elsewhere: forward), then that chain,
//! jumps followed, as nft would. Interfaces come from the routing table (the
//! route back to the source is taken as the incoming interface). What cannot
//! be known here makes the verdict uncertain, never a guess: a rate limit,
//! an interface with no route, a set that is not in the ruleset.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use madmind_api::firewall::{Action, AddrElem, AddrMatch, Chain, CtState, Hook, IfName, Proto, Rule, Ruleset};
use madmind_api::sessions::{Decision, Tuple, Verdict};

/// Most nested jumps followed (the ruleset check refuses loops).
const MAX_DEPTH: usize = 32;

/// Routes and local addresses of this machine.
#[derive(Debug, Clone, Default)]
pub struct Topology {
    /// (network, prefix length, device), longest prefix first.
    routes: Vec<(u32, u8, String)>,
    default_dev: Option<String>,
    local: HashSet<Ipv4Addr>,
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) }
}

impl Topology {
    pub fn new(routes: Vec<(Ipv4Addr, u8, String)>, default_dev: Option<String>, local: HashSet<Ipv4Addr>) -> Self {
        let mut routes: Vec<(u32, u8, String)> =
            routes.into_iter().map(|(net, len, dev)| (u32::from(net) & mask(len), len, dev)).collect();
        routes.sort_by(|a, b| b.1.cmp(&a.1));
        Self { routes, default_dev, local }
    }

    pub fn is_local(&self, ip: Ipv4Addr) -> bool {
        ip.is_loopback() || self.local.contains(&ip)
    }

    /// The device of the route to `ip` (longest prefix, else the default).
    pub fn dev_for(&self, ip: Ipv4Addr) -> Option<&str> {
        let addr = u32::from(ip);
        self.routes
            .iter()
            .find(|(net, len, _)| addr & mask(*len) == *net)
            .map(|(_, _, dev)| dev.as_str())
            .or(self.default_dev.as_deref())
    }

    /// From `ip -j -4 route show table main` and `ip -j -4 addr show`.
    pub fn from_ip_json(routes: &str, addrs: &str) -> Result<Self, String> {
        let routes: serde_json::Value = serde_json::from_str(routes).map_err(|e| format!("ip route: {e}"))?;
        let addrs: serde_json::Value = serde_json::from_str(addrs).map_err(|e| format!("ip addr: {e}"))?;
        let mut list = Vec::new();
        let mut default_dev = None;
        for r in routes.as_array().into_iter().flatten() {
            let (Some(dst), Some(dev)) = (r.get("dst").and_then(|v| v.as_str()), r.get("dev").and_then(|v| v.as_str()))
            else {
                continue;
            };
            if dst == "default" {
                default_dev.get_or_insert_with(|| dev.to_string());
                continue;
            }
            let (net, len) = match dst.split_once('/') {
                Some((n, l)) => (n, l.parse::<u8>().unwrap_or(32)),
                None => (dst, 32),
            };
            if let Ok(net) = net.parse::<Ipv4Addr>() {
                list.push((net, len.min(32), dev.to_string()));
            }
        }
        let mut local = HashSet::new();
        for iface in addrs.as_array().into_iter().flatten() {
            for a in iface.get("addr_info").and_then(|v| v.as_array()).into_iter().flatten() {
                if let Some(ip) = a.get("local").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()) {
                    local.insert(ip);
                }
            }
        }
        Ok(Self::new(list, default_dev, local))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Maybe,
}

fn all(results: impl IntoIterator<Item = Tri>) -> Tri {
    let mut out = Tri::Yes;
    for r in results {
        match r {
            Tri::No => return Tri::No,
            Tri::Maybe => out = Tri::Maybe,
            Tri::Yes => {}
        }
    }
    out
}

fn tri(b: bool) -> Tri {
    if b { Tri::Yes } else { Tri::No }
}

fn negate(t: Tri, not: bool) -> Tri {
    match (t, not) {
        (Tri::Yes, true) => Tri::No,
        (Tri::No, true) => Tri::Yes,
        (t, _) => t,
    }
}

fn elem_contains(e: &AddrElem, ip: Ipv4Addr) -> bool {
    let a = u32::from(ip);
    match *e {
        AddrElem::Host(h) => h == ip,
        AddrElem::Net(n, len) => a & mask(len) == u32::from(n) & mask(len),
        AddrElem::Range(lo, hi) => (u32::from(lo)..=u32::from(hi)).contains(&a),
    }
}

/// The packet as a chain sees it.
#[derive(Debug, Clone)]
struct Packet {
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    dport: Option<u16>,
    /// None: unknown. Some(""): no interface at this hook (oif before routing).
    iif: Option<String>,
    oif: Option<String>,
    mark: u32,
}

fn if_match(pattern: &IfName, not: bool, dev: Option<&str>) -> Tri {
    let Some(dev) = dev else { return Tri::Maybe };
    let p = pattern.as_str();
    let m = match p.strip_suffix('+') {
        Some(prefix) => dev.starts_with(prefix),
        None => dev == p,
    };
    negate(tri(m), not)
}

struct Eval<'a> {
    chains: HashMap<&'a str, &'a Chain>,
    sets: HashMap<&'a str, &'a [AddrElem]>,
    topo: &'a Topology,
}

/// How a chain ends for the packet.
enum Outcome<'a> {
    Accept(&'a str, Option<&'a str>),
    Drop(&'a str, Option<&'a str>),
    Unknown(&'a str, Option<&'a str>),
    /// Fell off the end of the base chain: its policy (accept).
    Policy,
    Dnat(Ipv4Addr, Option<u16>),
    Redirect(Option<u16>),
}

impl<'a> Eval<'a> {
    fn addr(&self, m: &AddrMatch, ip: Ipv4Addr) -> Tri {
        let hit = match (&m.set, &m.addr) {
            (Some(set), _) => match self.sets.get(set.as_str()) {
                Some(elems) => tri(elems.iter().any(|e| elem_contains(e, ip))),
                None => return Tri::Maybe,
            },
            (None, Some(e)) => tri(elem_contains(e, ip)),
            (None, None) => Tri::Yes,
        };
        negate(hit, m.not)
    }

    fn matches(&self, r: &Rule, p: &Packet) -> Tri {
        let mut out = Vec::with_capacity(8);
        if let Some(iif) = &r.iif {
            out.push(if_match(iif, r.iif_not, p.iif.as_deref()));
        }
        if let Some(oif) = &r.oif {
            out.push(if_match(oif, r.oif_not, p.oif.as_deref()));
        }
        if let Some(m) = &r.saddr {
            out.push(self.addr(m, p.src));
        }
        if let Some(m) = &r.daddr {
            out.push(self.addr(m, p.dst));
        }
        if let Some(proto) = r.proto {
            let num = match proto {
                Proto::Tcp => 6,
                Proto::Udp => 17,
                Proto::Icmp => 1,
                Proto::Number(n) => n,
            };
            out.push(tri(num == p.proto));
        }
        if !r.dport.is_empty() {
            out.push(tri(p.dport.is_some_and(|d| r.dport.iter().any(|pr| (pr.low..=pr.high).contains(&d)))));
        }
        if !r.ct_state.is_empty() {
            out.push(tri(r.ct_state.contains(&CtState::New)));
        }
        if let Some(m) = &r.ct_mark {
            out.push(tri(p.mark & m.mask == m.value));
        }
        if r.daddr_local {
            out.push(tri(self.topo.is_local(p.dst)));
        }
        if r.limit.is_some() {
            out.push(Tri::Maybe);
        }
        all(out)
    }

    /// Run base chain `base` for the packet.
    fn run(&self, base: &'a Chain, p: &mut Packet) -> Outcome<'a> {
        let mut stack: Vec<(&'a Chain, usize)> = vec![(base, 0)];
        while let Some((chain, idx)) = stack.pop() {
            let Some(rule) = chain.rules.get(idx) else {
                if stack.is_empty() {
                    return Outcome::Policy;
                }
                continue; // end of a regular chain: back to the caller
            };
            stack.push((chain, idx + 1));
            let name = chain.name.as_str();
            let comment = rule.comment.as_ref().map(|c| c.as_str());
            let m = self.matches(rule, p);
            if m == Tri::No {
                continue;
            }
            match &rule.action {
                Action::Log { .. } => {}
                _ if m == Tri::Maybe => return Outcome::Unknown(name, comment),
                Action::Accept | Action::Snat { .. } | Action::Masquerade { .. } | Action::Netmap { .. } => {
                    return Outcome::Accept(name, comment);
                }
                Action::Drop | Action::Reject { .. } => return Outcome::Drop(name, comment),
                Action::Return => {
                    stack.pop();
                    if stack.is_empty() {
                        return Outcome::Policy;
                    }
                }
                Action::Jump { chain: target } => {
                    if stack.len() > MAX_DEPTH {
                        return Outcome::Unknown(name, comment);
                    }
                    match self.chains.get(target.as_str()) {
                        Some(next) => stack.push((next, 0)),
                        None => return Outcome::Unknown(name, comment),
                    }
                }
                Action::SetCtMark { value, mask } => p.mark = (p.mark & !mask) ^ value,
                Action::Dnat { addr, port } => return Outcome::Dnat(*addr, port.map(|r| r.low)),
                Action::Redirect { port } => return Outcome::Redirect(port.map(|r| r.low)),
            }
        }
        Outcome::Policy
    }
}

fn verdict(decision: Decision, hook: &str, chain: Option<&str>, rule: Option<&str>) -> Verdict {
    Verdict { decision, hook: Some(hook.to_string()), chain: chain.map(str::to_string), rule: rule.map(str::to_string) }
}

/// The verdict of `ruleset` on a connection with original tuple `orig`.
pub fn evaluate(ruleset: &Ruleset, topo: &Topology, proto: u8, orig: &Tuple) -> Verdict {
    let ev = Eval {
        chains: ruleset.chains.iter().map(|c| (c.name.as_str(), c)).collect(),
        sets: ruleset.sets.iter().map(|s| (s.name.as_str(), s.elements.as_slice())).collect(),
        topo,
    };
    let base = |hook: Hook| ruleset.chains.iter().find(|c| c.hook == Some(hook));
    let src_local = topo.is_local(orig.src);
    // Sent by this machine elsewhere: output path, no MADMIN filter chain
    if src_local && !topo.is_local(orig.dst) {
        return Verdict { decision: Decision::Allowed, hook: None, chain: None, rule: None };
    }
    let mut p = Packet {
        proto,
        src: orig.src,
        dst: orig.dst,
        dport: orig.dport,
        iif: if src_local { Some("lo".into()) } else { topo.dev_for(orig.src).map(str::to_string) },
        oif: Some(String::new()),
        mark: 0,
    };

    // Destination NAT (not for packets of this machine: they take nat output)
    if !src_local && let Some(pre) = base(Hook::Prerouting) {
        match ev.run(pre, &mut p) {
            Outcome::Dnat(addr, port) => {
                p.dst = addr;
                if port.is_some() {
                    p.dport = port;
                }
            }
            Outcome::Redirect(port) => {
                // To this machine: any of its addresses decides the same
                p.dst = topo.local.iter().next().copied().unwrap_or(Ipv4Addr::LOCALHOST);
                if port.is_some() {
                    p.dport = port;
                }
            }
            Outcome::Drop(c, r) => return verdict(Decision::Denied, "prerouting", Some(c), r),
            Outcome::Unknown(c, r) => return verdict(Decision::Uncertain, "prerouting", Some(c), r),
            Outcome::Accept(..) | Outcome::Policy => {}
        }
    }

    let (hook, name) = if topo.is_local(p.dst) {
        (Hook::Input, "input")
    } else {
        p.oif = topo.dev_for(p.dst).map(str::to_string);
        (Hook::Forward, "forward")
    };
    let Some(chain) = base(hook) else {
        return Verdict { decision: Decision::Allowed, hook: Some(name.into()), chain: None, rule: None };
    };
    match ev.run(chain, &mut p) {
        Outcome::Accept(c, r) => verdict(Decision::Allowed, name, Some(c), r),
        Outcome::Drop(c, r) => verdict(Decision::Denied, name, Some(c), r),
        Outcome::Unknown(c, r) => verdict(Decision::Uncertain, name, Some(c), r),
        // NAT actions are refused in filter chains; the policy is accept
        Outcome::Policy | Outcome::Dnat(..) | Outcome::Redirect(..) => verdict(Decision::Allowed, name, None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs(json: &str) -> Ruleset {
        let r: Ruleset = serde_json::from_str(json).unwrap_or_else(|e| panic!("ruleset: {e}"));
        r.check().unwrap_or_else(|e| panic!("check: {e}"));
        r
    }

    fn topo() -> Topology {
        Topology::new(
            vec![
                ("10.0.0.0".parse().unwrap_or(Ipv4Addr::UNSPECIFIED), 24, "lan0".into()),
                ("198.51.100.0".parse().unwrap_or(Ipv4Addr::UNSPECIFIED), 24, "wan0".into()),
            ],
            Some("wan0".into()),
            ["10.0.0.1", "198.51.100.1"].iter().filter_map(|s| s.parse().ok()).collect(),
        )
    }

    fn tcp(src: &str, dst: &str, dport: u16) -> Tuple {
        Tuple {
            src: src.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            dst: dst.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            sport: Some(40000),
            dport: Some(dport),
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
        }
    }

    /// The shape of MADMIN's ruleset: built-ins, a jump, an implicit deny.
    const RULESET: &str = r#"{
      "sets": [{"name": "ao_admins", "elements": ["10.0.0.50", "10.0.0.60-10.0.0.70"]}],
      "chains": [
        {"name": "input", "hook": "input", "rules": [
          {"ct_state": ["established", "related"], "action": {"type": "accept"}, "comment": "MADMIN_BUILTIN_ESTABLISHED"},
          {"iif": "lo", "action": {"type": "accept"}, "comment": "MADMIN_BUILTIN_LOOPBACK"},
          {"action": {"type": "jump", "chain": "mod_vpn_input"}},
          {"iif": "wan0", "proto": "tcp", "dport": ["7443"], "action": {"type": "accept"}, "comment": "ID_ui"},
          {"saddr": {"set": "ao_admins"}, "proto": "tcp", "dport": ["22"], "action": {"type": "accept"}, "comment": "ID_ssh"},
          {"proto": "tcp", "dport": ["8080"], "limit": {"rate": 10, "per": "second"}, "action": {"type": "accept"}, "comment": "ID_lim"},
          {"action": {"type": "drop"}, "comment": "MADMIN_INPUT_IMPLICIT_DENY"}
        ]},
        {"name": "mod_vpn_input", "rules": [
          {"proto": "udp", "dport": ["51820"], "action": {"type": "accept"}, "comment": "MOD_WG"},
          {"action": {"type": "return"}}
        ]},
        {"name": "prerouting", "hook": "prerouting", "rules": [
          {"iif": "wan0", "proto": "tcp", "dport": ["443"], "action": {"type": "dnat", "addr": "10.0.0.10", "port": "8443"}, "comment": "ID_pf"}
        ]},
        {"name": "forward", "hook": "forward", "rules": [
          {"ct_state": ["established", "related"], "action": {"type": "accept"}, "comment": "MADMIN_BUILTIN_ESTABLISHED"},
          {"iif": "lan0", "oif": "wan0", "action": {"type": "set_ct_mark", "value": 65536, "mask": 16711680}},
          {"iif": "lan0", "oif": "wan0", "proto": "tcp", "dport": ["80", "443"], "action": {"type": "accept"}, "comment": "ID_web"},
          {"daddr": {"addr": "10.0.0.10"}, "proto": "tcp", "dport": ["8443"], "action": {"type": "accept"}, "comment": "MADMIN_AUTO_DNAT_pf"},
          {"action": {"type": "drop"}, "comment": "MADMIN_IMPLICIT_DENY"}
        ]}
      ]
    }"#;

    fn decide(src: &str, dst: &str, proto: u8, dport: u16) -> (Decision, Option<String>) {
        let mut t = tcp(src, dst, dport);
        if proto == 1 {
            t.dport = None;
        }
        let v = evaluate(&rs(RULESET), &topo(), proto, &t);
        (v.decision, v.rule)
    }

    #[test]
    fn input_rules_in_order() {
        assert_eq!(decide("203.0.113.9", "198.51.100.1", 6, 7443), (Decision::Allowed, Some("ID_ui".into())));
        // the UI rule is on wan0 only: from the LAN, nothing accepts it
        assert_eq!(
            decide("10.0.0.9", "10.0.0.1", 6, 7443),
            (Decision::Denied, Some("MADMIN_INPUT_IMPLICIT_DENY".into()))
        );
        assert_eq!(decide("10.0.0.65", "10.0.0.1", 6, 22), (Decision::Allowed, Some("ID_ssh".into())));
        assert_eq!(decide("10.0.0.9", "10.0.0.1", 6, 22).0, Decision::Denied);
    }

    #[test]
    fn jump_and_return() {
        assert_eq!(decide("203.0.113.9", "198.51.100.1", 17, 51820), (Decision::Allowed, Some("MOD_WG".into())));
        assert_eq!(decide("203.0.113.9", "198.51.100.1", 17, 51821).0, Decision::Denied);
    }

    #[test]
    fn rate_limit_is_uncertain() {
        assert_eq!(decide("203.0.113.9", "198.51.100.1", 6, 8080), (Decision::Uncertain, Some("ID_lim".into())));
    }

    #[test]
    fn port_forward_then_forward_chain() {
        // DNAT to 10.0.0.10:8443, accepted by the port forward's companion
        let v = evaluate(&rs(RULESET), &topo(), 6, &tcp("203.0.113.9", "198.51.100.1", 443));
        assert_eq!(
            (v.decision, v.hook.as_deref(), v.rule.as_deref()),
            (Decision::Allowed, Some("forward"), Some("MADMIN_AUTO_DNAT_pf"))
        );
    }

    #[test]
    fn forward_policy_and_implicit_deny() {
        assert_eq!(decide("10.0.0.9", "93.184.216.34", 6, 443), (Decision::Allowed, Some("ID_web".into())));
        assert_eq!(decide("10.0.0.9", "93.184.216.34", 6, 25), (Decision::Denied, Some("MADMIN_IMPLICIT_DENY".into())));
        // from the WAN into the LAN without a port forward
        assert_eq!(decide("203.0.113.9", "10.0.0.20", 6, 80).0, Decision::Denied);
    }

    #[test]
    fn local_traffic() {
        // this machine to the internet: no MADMIN filter chain
        let v = evaluate(&rs(RULESET), &topo(), 6, &tcp("198.51.100.1", "93.184.216.34", 443));
        assert_eq!((v.decision, v.hook), (Decision::Allowed, None));
        // to itself: lo, the built-in loopback accept
        assert_eq!(
            decide("10.0.0.1", "10.0.0.1", 6, 5432),
            (Decision::Allowed, Some("MADMIN_BUILTIN_LOOPBACK".into()))
        );
    }

    #[test]
    fn unknown_set_or_interface_is_uncertain() {
        let r = rs(r#"{"sets": [], "chains": [{"name": "input", "hook": "input", "rules": [
            {"iif": "eth9", "action": {"type": "drop"}, "comment": "x"}]}]}"#);
        let t = Topology::new(vec![], None, ["10.0.0.1".parse().unwrap_or(Ipv4Addr::UNSPECIFIED)].into());
        // no route back to the source: its interface is unknown
        assert_eq!(evaluate(&r, &t, 6, &tcp("10.9.9.9", "10.0.0.1", 22)).decision, Decision::Uncertain);
    }

    #[test]
    fn topology_from_ip_json() {
        let routes = r#"[{"dst":"default","gateway":"198.51.100.254","dev":"wan0"},
                         {"dst":"10.0.0.0/24","dev":"lan0","prefsrc":"10.0.0.1"},
                         {"dst":"10.0.0.128/25","dev":"lan1"}]"#;
        let addrs = r#"[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
                        {"ifname":"lan0","addr_info":[{"local":"10.0.0.1","prefixlen":24}]}]"#;
        let t = Topology::from_ip_json(routes, addrs).unwrap_or_else(|e| panic!("{e}"));
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
        assert_eq!(t.dev_for(ip("10.0.0.200")), Some("lan1"));
        assert_eq!(t.dev_for(ip("10.0.0.5")), Some("lan0"));
        assert_eq!(t.dev_for(ip("8.8.8.8")), Some("wan0"));
        assert!(t.is_local(ip("10.0.0.1")) && !t.is_local(ip("10.0.0.2")));
    }
}
