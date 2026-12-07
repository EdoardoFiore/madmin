//! What the loaded ruleset decides about a connection's first packet.
//!
//! A tracked connection is judged as if its original direction sent a NEW
//! packet now: destination NAT in the prerouting chain, then the routing
//! decision (to this machine: input; elsewhere: forward), then that chain,
//! jumps followed, as nft would. Interfaces come from the routing table (the
//! route back to the source is taken as the incoming interface). What cannot
//! be known here makes the verdict uncertain, never a guess: a rate limit,
//! an interface with no route, a set that is not in the ruleset.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;

use madmind_api::firewall::{Action, AddrElem, AddrMatch, Chain, CtState, Hook, IfName, Proto, Rule, Ruleset};
use madmind_api::sessions::{Decision, Tuple, Verdict};
use madmind_api::trace::{StepResult, TraceNat, TracePacket, TraceReply, TraceStep};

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
    /// Destination NAT (dnat or redirect) by a rule.
    Dnat(&'a str, Option<&'a str>, &'a Action),
    /// Source NAT (snat, masquerade, netmap): accepted, rewritten.
    Snat(&'a str, Option<&'a str>, &'a Action),
}

/// A rule met (tracer).
struct Raw<'a> {
    chain: &'a str,
    index: usize,
    rule: &'a Rule,
    result: Tri,
}

fn action_name(a: &Action) -> &'static str {
    match a {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject { .. } => "reject",
        Action::Return => "return",
        Action::Jump { .. } => "jump",
        Action::Log { .. } => "log",
        Action::Dnat { .. } => "dnat",
        Action::Redirect { .. } => "redirect",
        Action::Snat { .. } => "snat",
        Action::Netmap { .. } => "netmap",
        Action::Masquerade { .. } => "masquerade",
        Action::SetCtMark { .. } => "mark",
    }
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

    /// Run base chain `base` for the packet. `rec` records every rule met;
    /// `optimistic` (tracer): a rule that might match a terminal action is
    /// recorded and passed over, instead of ending with an unknown outcome.
    fn run(
        &self,
        base: &'a Chain,
        p: &mut Packet,
        mut rec: Option<&mut Vec<Raw<'a>>>,
        optimistic: bool,
    ) -> Outcome<'a> {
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
            if let Some(r) = rec.as_deref_mut() {
                r.push(Raw { chain: name, index: idx, rule, result: m });
            }
            if m == Tri::No {
                continue;
            }
            match &rule.action {
                Action::Log { .. } => {}
                _ if m == Tri::Maybe && optimistic => {}
                _ if m == Tri::Maybe => return Outcome::Unknown(name, comment),
                Action::Accept => return Outcome::Accept(name, comment),
                a @ (Action::Snat { .. } | Action::Masquerade { .. } | Action::Netmap { .. }) => {
                    return Outcome::Snat(name, comment, a);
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
                a @ (Action::Dnat { .. } | Action::Redirect { .. }) => return Outcome::Dnat(name, comment, a),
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
        match ev.run(pre, &mut p, None, false) {
            Outcome::Dnat(_, _, action) => rewrite(&mut p, action, topo),
            Outcome::Drop(c, r) => return verdict(Decision::Denied, "prerouting", Some(c), r),
            Outcome::Unknown(c, r) => return verdict(Decision::Uncertain, "prerouting", Some(c), r),
            Outcome::Accept(..) | Outcome::Policy | Outcome::Snat(..) => {}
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
    match ev.run(chain, &mut p, None, false) {
        Outcome::Accept(c, r) => verdict(Decision::Allowed, name, Some(c), r),
        Outcome::Drop(c, r) => verdict(Decision::Denied, name, Some(c), r),
        Outcome::Unknown(c, r) => verdict(Decision::Uncertain, name, Some(c), r),
        // NAT actions are refused in filter chains; the policy is accept
        Outcome::Policy | Outcome::Dnat(..) | Outcome::Snat(..) => verdict(Decision::Allowed, name, None, None),
    }
}

/// The packet after a dnat or redirect.
fn rewrite(p: &mut Packet, action: &Action, topo: &Topology) {
    match action {
        Action::Dnat { addr, port } => {
            p.dst = *addr;
            if let Some(port) = port {
                p.dport = Some(port.low);
            }
        }
        Action::Redirect { port } => {
            // To this machine: any of its addresses decides the same
            p.dst = topo.local.iter().next().copied().unwrap_or(Ipv4Addr::LOCALHOST);
            if let Some(port) = port {
                p.dport = Some(port.low);
            }
        }
        _ => {}
    }
}

fn nat_of(chain: &str, comment: Option<&str>, action: &Action) -> TraceNat {
    let (addr, port) = match action {
        Action::Dnat { addr, port } => (Some(addr.to_string()), port.map(|p| p.low)),
        Action::Redirect { port } => (None, port.map(|p| p.low)),
        Action::Snat { addr, to, .. } => (Some(to.map_or_else(|| addr.to_string(), |to| format!("{addr}-{to}"))), None),
        Action::Netmap { net } => (Some(net.to_string()), None),
        _ => (None, None),
    };
    TraceNat {
        chain: chain.to_string(),
        comment: comment.map(str::to_string),
        action: action_name(action).to_string(),
        addr,
        port,
    }
}

/// The rules met, as the tracer reports them.
fn take(
    steps: &mut Vec<TraceStep>,
    hook: &str,
    raw: Vec<Raw<'_>>,
    notes: &mut BTreeSet<&str>,
    uncertain: &'static str,
) {
    for r in raw {
        let result = match r.result {
            Tri::Yes => StepResult::Match,
            Tri::No => StepResult::NoMatch,
            Tri::Maybe => {
                if !matches!(r.rule.action, Action::Log { .. } | Action::SetCtMark { .. } | Action::Jump { .. }) {
                    notes.insert(uncertain);
                }
                StepResult::Unknown
            }
        };
        steps.push(TraceStep {
            hook: hook.to_string(),
            chain: r.chain.to_string(),
            index: r.index as u32,
            comment: r.rule.comment.as_ref().map(|c| c.as_str().to_string()),
            action: action_name(&r.rule.action).to_string(),
            result,
        });
    }
}

/// What `ruleset` does with the first packet of a connection, rule by rule.
pub fn trace(ruleset: &Ruleset, topo: &Topology, pkt: &TracePacket) -> TraceReply {
    let ev = Eval {
        chains: ruleset.chains.iter().map(|c| (c.name.as_str(), c)).collect(),
        sets: ruleset.sets.iter().map(|s| (s.name.as_str(), s.elements.as_slice())).collect(),
        topo,
    };
    let base = |hook: Hook| ruleset.chains.iter().find(|c| c.hook == Some(hook));
    let mut notes = BTreeSet::new();
    if topo.local.is_empty() {
        notes.insert("no_topology");
    }
    let mut steps: Vec<TraceStep> = Vec::new();
    let src_local = topo.is_local(pkt.src);
    let iif = match &pkt.iif {
        Some(i) => Some(i.as_str().to_string()),
        None if src_local => Some("lo".to_string()),
        None => topo.dev_for(pkt.src).map(str::to_string),
    };
    let mut reply = TraceReply {
        hook: None,
        iif: iif.clone(),
        oif: None,
        dnat: None,
        nat_exception: None,
        steps: Vec::new(),
        decision: Verdict { decision: Decision::Allowed, hook: None, chain: None, rule: None },
        snat: None,
        notes: Vec::new(),
    };
    let finish = |mut reply: TraceReply, steps: Vec<TraceStep>, notes: BTreeSet<&str>| {
        reply.steps = steps;
        reply.notes = notes.into_iter().map(str::to_string).collect();
        reply
    };
    // Sent by this machine elsewhere: output path, no MADMIN filter chain
    if src_local && !topo.is_local(pkt.dst) {
        return finish(reply, steps, notes);
    }
    let mut p = Packet {
        proto: pkt.proto,
        src: pkt.src,
        dst: pkt.dst,
        dport: pkt.dport,
        iif,
        oif: Some(String::new()),
        mark: 0,
    };

    let mut redirected = false;
    if !src_local && let Some(pre) = base(Hook::Prerouting) {
        let mut raw = Vec::new();
        let out = ev.run(pre, &mut p, Some(&mut raw), true);
        take(&mut steps, "prerouting", raw, &mut notes, "uncertain_dnat");
        match out {
            Outcome::Dnat(c, r, action) => {
                redirected = matches!(action, Action::Redirect { .. });
                reply.dnat = Some(nat_of(c, r, action));
                rewrite(&mut p, action, topo);
            }
            Outcome::Accept(c, r) => {
                reply.nat_exception = Some(TraceNat {
                    chain: c.to_string(),
                    comment: r.map(str::to_string),
                    action: "accept".into(),
                    addr: None,
                    port: None,
                });
            }
            Outcome::Drop(c, r) => {
                reply.decision = verdict(Decision::Denied, "prerouting", Some(c), r);
                return finish(reply, steps, notes);
            }
            Outcome::Unknown(..) | Outcome::Policy | Outcome::Snat(..) => {}
        }
    }

    let (hook, name) = if redirected || topo.is_local(p.dst) {
        (Hook::Input, "input")
    } else {
        p.oif = match &pkt.oif {
            Some(o) => Some(o.as_str().to_string()),
            None => topo.dev_for(p.dst).map(str::to_string),
        };
        reply.oif = p.oif.clone();
        (Hook::Forward, "forward")
    };
    reply.hook = Some(name.to_string());
    let Some(chain) = base(hook) else {
        reply.decision = Verdict { decision: Decision::Allowed, hook: Some(name.into()), chain: None, rule: None };
        return finish(reply, steps, notes);
    };
    let mut raw = Vec::new();
    let out = ev.run(chain, &mut p, Some(&mut raw), true);
    take(&mut steps, name, raw, &mut notes, "uncertain_rule");
    reply.decision = match out {
        Outcome::Accept(c, r) => verdict(Decision::Allowed, name, Some(c), r),
        Outcome::Drop(c, r) => verdict(Decision::Denied, name, Some(c), r),
        Outcome::Unknown(c, r) => verdict(Decision::Uncertain, name, Some(c), r),
        Outcome::Policy | Outcome::Dnat(..) | Outcome::Snat(..) => verdict(Decision::Allowed, name, None, None),
    };

    // Source NAT of a forwarded, accepted packet (the conntrack mark the
    // forward chain set is what policy NAT matches on)
    if hook == Hook::Forward
        && reply.decision.decision == Decision::Allowed
        && let Some(post) = base(Hook::Postrouting)
    {
        let mut raw = Vec::new();
        let out = ev.run(post, &mut p, Some(&mut raw), true);
        take(&mut steps, "postrouting", raw, &mut notes, "uncertain_rule");
        reply.snat = match out {
            Outcome::Snat(c, r, action) => Some(nat_of(c, r, action)),
            Outcome::Accept(c, r) => Some(TraceNat {
                chain: c.to_string(),
                comment: r.map(str::to_string),
                action: "accept".into(),
                addr: None,
                port: None,
            }),
            _ => None,
        };
    }
    finish(reply, steps, notes)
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

    fn pkt(src: &str, dst: &str, proto: u8, dport: u16) -> TracePacket {
        TracePacket {
            proto,
            src: src.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            dst: dst.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            sport: None,
            dport: Some(dport),
            iif: None,
            oif: None,
        }
    }

    const NAT: &str = r#",
        {"name": "postrouting", "hook": "postrouting", "rules": [
          {"daddr": {"addr": "203.0.113.0/24"}, "action": {"type": "accept"}, "comment": "ID_nonat"},
          {"oif": "wan0", "ct_mark": {"value": 65536, "mask": 16711680}, "action": {"type": "masquerade"}, "comment": "MADMIN_AUTO_NAT_web"}
        ]}
      ]
    }"#;

    fn with_nat() -> Ruleset {
        let base = RULESET.trim_end().trim_end_matches('}').trim_end().trim_end_matches(']');
        rs(&format!("{base}{NAT}"))
    }

    #[test]
    fn trace_policy_nat_and_steps() {
        let r = trace(&with_nat(), &topo(), &pkt("10.0.0.5", "93.184.216.34", 6, 443));
        assert_eq!(r.hook.as_deref(), Some("forward"));
        assert_eq!((r.iif.as_deref(), r.oif.as_deref()), (Some("lan0"), Some("wan0")));
        assert_eq!((r.decision.decision, r.decision.rule.as_deref()), (Decision::Allowed, Some("ID_web")));
        let snat = r.snat.unwrap_or_else(|| panic!("no snat"));
        assert_eq!((snat.action.as_str(), snat.comment.as_deref()), ("masquerade", Some("MADMIN_AUTO_NAT_web")));
        let fwd: Vec<_> = r.steps.iter().filter(|s| s.hook == "forward").map(|s| (s.index, s.result)).collect();
        assert_eq!(fwd, vec![(0, StepResult::NoMatch), (1, StepResult::Match), (2, StepResult::Match)]);
        // to the exempted network: accepted, no NAT
        let r = trace(&with_nat(), &topo(), &pkt("10.0.0.5", "203.0.113.7", 6, 443));
        assert_eq!(r.snat.map(|s| s.action), Some("accept".into()));
    }

    #[test]
    fn trace_port_forward_and_module_chain() {
        let r = trace(&with_nat(), &topo(), &pkt("203.0.113.9", "198.51.100.1", 6, 443));
        let d = r.dnat.unwrap_or_else(|| panic!("no dnat"));
        assert_eq!((d.addr.as_deref(), d.port, d.comment.as_deref()), (Some("10.0.0.10"), Some(8443), Some("ID_pf")));
        assert_eq!(r.decision.rule.as_deref(), Some("MADMIN_AUTO_DNAT_pf"));
        // WireGuard: decided by the module chain, its steps reported
        let r = trace(&with_nat(), &topo(), &pkt("203.0.113.9", "198.51.100.1", 17, 51820));
        assert_eq!((r.decision.chain.as_deref(), r.decision.rule.as_deref()), (Some("mod_vpn_input"), Some("MOD_WG")));
        assert!(r.steps.iter().any(|s| s.chain == "mod_vpn_input" && s.result == StepResult::Match));
    }

    #[test]
    fn trace_goes_past_uncertain_rules() {
        // the rate-limited accept might match: noted, then the implicit deny
        let r = trace(&with_nat(), &topo(), &pkt("198.51.100.9", "198.51.100.1", 6, 8080));
        assert_eq!(r.decision.rule.as_deref(), Some("MADMIN_INPUT_IMPLICIT_DENY"));
        assert_eq!(r.notes, vec!["uncertain_rule".to_string()]);
        assert!(r.steps.iter().any(|s| s.comment.as_deref() == Some("ID_lim") && s.result == StepResult::Unknown));
        // given interfaces win over the routes
        let mut p = pkt("10.0.0.5", "93.184.216.34", 6, 443);
        p.iif = "lan9".parse().ok();
        let r = trace(&with_nat(), &topo(), &p);
        assert_eq!((r.iif.as_deref(), r.decision.rule.as_deref()), (Some("lan9"), Some("MADMIN_IMPLICIT_DENY")));
    }
}
