//! Rules that can never decide anything (`firewall_shadow`, see
//! [`madmind_api::shadow`]).
//!
//! Each base chain is flattened into the terminal rules a packet can meet, in
//! order, each with every condition on its path (the matches of the jumps
//! that lead to it, then its own). A rule is useless when an earlier one
//! covers it: each condition of the earlier rule follows from the conditions
//! of the later one. In postrouting, a match on a policy's connection mark
//! also carries the conditions of the forward rule that set it, so an
//! Advanced NAT rule is seen to override the policy's NAT.

use std::collections::HashMap;

use madmind_api::firewall::{
    Action, AddrElem, AddrMatch, Chain, CtState, Hook, IfName, Mark, PortRange, Proto, Rule, Ruleset,
};
use madmind_api::shadow::{RuleRef, ShadowFinding, ShadowKind, ShadowReply};

/// Deepest chain of jumps followed (the ruleset check refuses loops).
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq)]
enum Atom<'a> {
    Iif(&'a IfName, bool),
    Oif(&'a IfName, bool),
    Saddr(&'a AddrMatch),
    Daddr(&'a AddrMatch),
    Proto(Proto),
    Dport(&'a [PortRange]),
    CtState(&'a [CtState]),
    CtMark(Mark),
    DaddrLocal,
}

/// The conditions of a rule (its rate limit aside).
fn atoms(r: &Rule) -> Vec<Atom<'_>> {
    let mut out = Vec::new();
    if let Some(i) = &r.iif {
        out.push(Atom::Iif(i, r.iif_not));
    }
    if let Some(o) = &r.oif {
        out.push(Atom::Oif(o, r.oif_not));
    }
    if let Some(a) = &r.saddr {
        out.push(Atom::Saddr(a));
    }
    if let Some(a) = &r.daddr {
        out.push(Atom::Daddr(a));
    }
    if let Some(p) = r.proto {
        out.push(Atom::Proto(p));
    }
    if !r.dport.is_empty() {
        out.push(Atom::Dport(&r.dport));
    }
    if !r.ct_state.is_empty() {
        out.push(Atom::CtState(&r.ct_state));
    }
    if let Some(m) = r.ct_mark {
        out.push(Atom::CtMark(m));
    }
    if r.daddr_local {
        out.push(Atom::DaddrLocal);
    }
    out
}

/// What a terminal rule decides.
#[derive(Debug, PartialEq)]
enum Decision<'a> {
    Accept,
    Drop,
    Reject,
    /// nat hooks: no address rewritten (accept, or return from the base chain)
    NoNat,
    Nat(&'a Action),
}

fn decision(hook: Hook, a: &Action) -> Option<Decision<'_>> {
    Some(match a {
        Action::Accept | Action::Return if hook.is_nat() => Decision::NoNat,
        Action::Accept | Action::Return => Decision::Accept,
        Action::Drop => Decision::Drop,
        Action::Reject { .. } => Decision::Reject,
        Action::Dnat { .. }
        | Action::Redirect { .. }
        | Action::Snat { .. }
        | Action::Netmap { .. }
        | Action::Masquerade { .. } => Decision::Nat(a),
        Action::Jump { .. } | Action::Log { .. } | Action::SetCtMark { .. } => return None,
    })
}

struct Entry<'a> {
    chain: &'a str,
    index: usize,
    rule: &'a Rule,
    conds: Vec<Atom<'a>>,
    /// Met by every packet its conditions describe: no rate limit on the
    /// path, no conditional return before it.
    can_cover: bool,
    decision: Decision<'a>,
    /// The connection mark the rule just before it sets (a policy's NAT).
    nat_mark: Option<u32>,
}

struct Walk<'a> {
    chains: HashMap<&'a str, &'a Chain>,
    hook: Hook,
    entries: Vec<Entry<'a>>,
    /// mark value -> the conditions of each rule that sets it
    marks: HashMap<u32, Vec<Vec<Atom<'a>>>>,
}

impl<'a> Walk<'a> {
    fn chain(&mut self, chain: &'a Chain, prefix: &[Atom<'a>], prefix_ok: bool, base: bool, depth: usize) {
        let mut tainted = false;
        for (index, r) in chain.rules.iter().enumerate() {
            let mut conds = prefix.to_vec();
            conds.extend(atoms(r));
            let ok = prefix_ok && !tainted && r.limit.is_none();
            match &r.action {
                Action::Jump { chain: target } => {
                    if depth < MAX_DEPTH
                        && let Some(t) = self.chains.get(target.as_str()).copied()
                    {
                        self.chain(t, &conds, ok, false, depth + 1);
                    }
                }
                Action::Return if !base => {
                    if atoms(r).is_empty() && r.limit.is_none() {
                        return; // the rest of the chain is never met from here
                    }
                    tainted = true;
                }
                Action::SetCtMark { value, .. } => {
                    self.marks.entry(*value).or_default().push(conds);
                }
                a => {
                    if let Some(d) = decision(self.hook, a) {
                        let nat_mark = match index.checked_sub(1).and_then(|i| chain.rules.get(i)) {
                            Some(Rule { action: Action::SetCtMark { value, .. }, .. }) => Some(*value),
                            _ => None,
                        };
                        self.entries.push(Entry {
                            chain: chain.name.as_str(),
                            index,
                            rule: r,
                            conds,
                            can_cover: ok,
                            decision: d,
                            nat_mark,
                        });
                    }
                }
            }
        }
    }
}

/// `p` matches every interface `q` matches (patterns `eth+`).
fn if_covers(p: &IfName, q: &IfName) -> bool {
    match (p.as_str().strip_suffix('+'), q.as_str().strip_suffix('+')) {
        (Some(pp), Some(qp)) => qp.starts_with(pp),
        (Some(pp), None) => q.as_str().starts_with(pp),
        (None, Some(_)) => false,
        (None, None) => p == q,
    }
}

fn if_overlap(p: &IfName, q: &IfName) -> bool {
    match (p.as_str().strip_suffix('+'), q.as_str().strip_suffix('+')) {
        (Some(pp), Some(qp)) => pp.starts_with(qp) || qp.starts_with(pp),
        (Some(pp), None) => q.as_str().starts_with(pp),
        (None, Some(qp)) => p.as_str().starts_with(qp),
        (None, None) => p == q,
    }
}

/// `y` (a condition of the later rule) implies interface condition `x`.
fn if_implies(y: &IfName, y_not: bool, x: &IfName, x_not: bool) -> bool {
    match (x_not, y_not) {
        (false, false) => if_covers(x, y),
        (true, false) => !if_overlap(x, y),
        (true, true) => if_covers(y, x),
        (false, true) => false,
    }
}

fn span(e: &AddrElem) -> (u32, u32) {
    match *e {
        AddrElem::Host(h) => (u32::from(h), u32::from(h)),
        AddrElem::Net(n, len) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            let lo = u32::from(n) & mask;
            (lo, lo | !mask)
        }
        AddrElem::Range(a, b) => (u32::from(a), u32::from(b)),
    }
}

/// `y` implies address condition `x`. Sets only by name: their contents change.
fn addr_implies(y: &AddrMatch, x: &AddrMatch) -> bool {
    if x == y {
        return true;
    }
    let (Some(xa), Some(ya)) = (&x.addr, &y.addr) else { return false };
    if x.set.is_some() || y.set.is_some() {
        return false;
    }
    let ((xl, xh), (yl, yh)) = (span(xa), span(ya));
    match (x.not, y.not) {
        (false, false) => xl <= yl && yh <= xh,
        (true, false) => yh < xl || xh < yl,
        (true, true) => yl <= xl && xh <= yh,
        (false, true) => false,
    }
}

fn implies(y: &Atom, x: &Atom) -> bool {
    match (x, y) {
        (Atom::Iif(xn, xnot), Atom::Iif(yn, ynot)) | (Atom::Oif(xn, xnot), Atom::Oif(yn, ynot)) => {
            if_implies(yn, *ynot, xn, *xnot)
        }
        (Atom::Saddr(x), Atom::Saddr(y)) | (Atom::Daddr(x), Atom::Daddr(y)) => addr_implies(y, x),
        (Atom::Proto(x), Atom::Proto(y)) => x == y,
        (Atom::Dport(x), Atom::Dport(y)) => y.iter().all(|r| x.iter().any(|o| o.low <= r.low && r.high <= o.high)),
        (Atom::CtState(x), Atom::CtState(y)) => y.iter().all(|s| x.contains(s)),
        (Atom::CtMark(x), Atom::CtMark(y)) => x == y,
        (Atom::DaddrLocal, Atom::DaddrLocal) => true,
        _ => false,
    }
}

/// Every packet `b` describes is also described by `a`.
fn covers(a: &[Atom], b: &[Atom]) -> bool {
    a.iter().all(|x| b.iter().any(|y| implies(y, x)))
}

fn rule_ref(e: &Entry) -> RuleRef {
    RuleRef {
        chain: e.chain.to_string(),
        index: e.index,
        comment: e.rule.comment.as_ref().map(|c| c.as_str().to_string()),
    }
}

/// The conditions of a postrouting rule with those of the forward rule that
/// set the connection mark it matches (when exactly one sets it).
fn expand<'a>(conds: &[Atom<'a>], marks: &HashMap<u32, Vec<Vec<Atom<'a>>>>) -> Vec<Atom<'a>> {
    let mut out = conds.to_vec();
    for c in conds {
        if let Atom::CtMark(m) = c
            && let Some([setter]) = marks.get(&m.value).map(Vec::as_slice)
        {
            out.extend(setter.iter().filter(|a| !matches!(a, Atom::CtMark(_))).cloned());
        }
    }
    out
}

fn hook_name(h: Hook) -> &'static str {
    match h {
        Hook::Input => "input",
        Hook::Forward => "forward",
        Hook::Prerouting => "prerouting",
        Hook::Postrouting => "postrouting",
    }
}

fn walk<'a>(ruleset: &'a Ruleset, hook: Hook) -> Walk<'a> {
    let mut w = Walk {
        chains: ruleset.chains.iter().map(|c| (c.name.as_str(), c)).collect(),
        hook,
        entries: Vec::new(),
        marks: HashMap::new(),
    };
    if let Some(base) = ruleset.chains.iter().find(|c| c.hook == Some(hook)) {
        w.chain(base, &[], true, true, 0);
    }
    w
}

pub fn analyze(ruleset: &Ruleset) -> ShadowReply {
    let mut findings = Vec::new();
    // The marks of the policies are set in forward and matched in postrouting
    let forward_marks = walk(ruleset, Hook::Forward).marks;
    for hook in [Hook::Prerouting, Hook::Input, Hook::Forward, Hook::Postrouting] {
        let w = walk(ruleset, hook);
        let marks = if hook == Hook::Postrouting { &forward_marks } else { &w.marks };
        for (j, later) in w.entries.iter().enumerate() {
            if later.rule.comment.is_none() {
                continue;
            }
            let b = expand(&later.conds, marks);
            let Some(earlier) = w.entries[..j].iter().find(|e| e.can_cover && covers(&e.conds, &b)) else {
                continue;
            };
            let kind = if earlier.decision != later.decision {
                ShadowKind::Shadowed
            } else if !hook.is_nat() && earlier.nat_mark != later.nat_mark {
                ShadowKind::ShadowedNat
            } else if covers(&b, &expand(&earlier.conds, marks)) {
                ShadowKind::Duplicate
            } else {
                ShadowKind::Redundant
            };
            findings.push(ShadowFinding {
                hook: hook_name(hook).to_string(),
                rule: rule_ref(later),
                by: rule_ref(earlier),
                kind,
            });
        }
    }
    ShadowReply { findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs(json: &str) -> Ruleset {
        let r: Ruleset = serde_json::from_str(json).unwrap_or_else(|e| panic!("ruleset: {e}"));
        r.check().unwrap_or_else(|e| panic!("check: {e}"));
        r
    }

    fn found(reply: &ShadowReply) -> Vec<(String, String, ShadowKind)> {
        reply
            .findings
            .iter()
            .map(|f| (f.rule.comment.clone().unwrap_or_default(), f.by.comment.clone().unwrap_or_default(), f.kind))
            .collect()
    }

    #[test]
    fn accept_below_a_catch_all_drop() {
        let r = rs(r#"{"sets": [{"name": "ao_lan", "elements": ["10.0.0.0/24"]}], "chains": [
          {"name": "input", "hook": "input", "rules": [
            {"ct_state": ["established", "related"], "action": {"type": "accept"}, "comment": "MADMIN_BUILTIN_ESTABLISHED"},
            {"iif": "eth0", "proto": "tcp", "dport": ["20-30"], "action": {"type": "accept"}, "comment": "ID_a"},
            {"iif": "eth0", "proto": "tcp", "dport": ["22"], "action": {"type": "accept"}, "comment": "ID_b"},
            {"iif": "eth0", "proto": "tcp", "dport": ["22"], "action": {"type": "accept"}, "comment": "ID_c"},
            {"proto": "tcp", "dport": ["25"], "saddr": {"set": "ao_lan"}, "action": {"type": "drop"}, "comment": "ID_d"},
            {"action": {"type": "drop"}, "comment": "ID_all"},
            {"iif": "eth0", "proto": "udp", "dport": ["53"], "action": {"type": "accept"}, "comment": "ID_late"},
            {"action": {"type": "drop"}, "comment": "MADMIN_INPUT_IMPLICIT_DENY"}
          ]}]}"#);
        assert_eq!(
            found(&analyze(&r)),
            vec![
                ("ID_b".into(), "ID_a".into(), ShadowKind::Redundant),
                ("ID_c".into(), "ID_a".into(), ShadowKind::Redundant),
                ("ID_late".into(), "ID_all".into(), ShadowKind::Shadowed),
                ("MADMIN_INPUT_IMPLICIT_DENY".into(), "ID_all".into(), ShadowKind::Duplicate),
            ]
        );
    }

    #[test]
    fn sets_by_name_and_limits_never_cover() {
        let r = rs(
            r#"{"sets": [{"name": "ao_a", "elements": ["10.0.0.0/8"]}, {"name": "ao_b", "elements": ["10.1.0.0/16"]}],
          "chains": [{"name": "input", "hook": "input", "rules": [
            {"saddr": {"set": "ao_a"}, "action": {"type": "drop"}, "comment": "ID_a"},
            {"saddr": {"set": "ao_b"}, "action": {"type": "accept"}, "comment": "ID_b"},
            {"proto": "tcp", "limit": {"rate": 10, "per": "minute"}, "action": {"type": "drop"}, "comment": "ID_lim"},
            {"proto": "tcp", "dport": ["80"], "action": {"type": "accept"}, "comment": "ID_web"},
            {"saddr": {"addr": "192.168.0.0/16"}, "action": {"type": "drop"}, "comment": "ID_net"},
            {"saddr": {"addr": "192.168.1.5"}, "proto": "udp", "action": {"type": "drop"}, "comment": "ID_host"},
            {"saddr": {"addr": "192.168.1.0/24", "not": true}, "iif": "eth1", "action": {"type": "drop"}, "comment": "ID_notnet"}
          ]}]}"#,
        );
        assert_eq!(found(&analyze(&r)), vec![("ID_host".into(), "ID_net".into(), ShadowKind::Redundant)]);
    }

    #[test]
    fn across_forward_groups_and_returns() {
        let r = rs(r#"{"sets": [], "chains": [
          {"name": "forward", "hook": "forward", "rules": [
            {"action": {"type": "jump", "chain": "mod_vpn_forward"}},
            {"iif": "lan0", "oif": "wan0", "action": {"type": "jump", "chain": "mfwd_lan0_wan0"}},
            {"iif": "lan+", "action": {"type": "jump", "chain": "mfwd_lan_any"}},
            {"action": {"type": "drop"}, "comment": "MADMIN_IMPLICIT_DENY"}
          ]},
          {"name": "mod_vpn_forward", "rules": [
            {"iif": "wg0", "action": {"type": "return"}},
            {"action": {"type": "accept"}, "comment": "vpn all"}
          ]},
          {"name": "mfwd_lan0_wan0", "rules": [
            {"proto": "tcp", "action": {"type": "drop"}, "comment": "ID_web"}
          ]},
          {"name": "mfwd_lan_any", "rules": [
            {"proto": "tcp", "dport": ["443"], "action": {"type": "accept"}, "comment": "ID_https"}
          ]}
        ]}"#);
        // "vpn all" comes after a conditional return: it covers nothing.
        // ID_https (lan+, any out) is not covered by ID_web (lan0 -> wan0 only).
        assert!(found(&analyze(&r)).is_empty(), "{:?}", found(&analyze(&r)));

        let r = rs(r#"{"sets": [], "chains": [
          {"name": "forward", "hook": "forward", "rules": [
            {"iif": "lan+", "action": {"type": "jump", "chain": "mfwd_lan_any"}},
            {"iif": "lan0", "oif": "wan0", "action": {"type": "jump", "chain": "mfwd_lan0_wan0"}}
          ]},
          {"name": "mfwd_lan_any", "rules": [
            {"proto": "tcp", "action": {"type": "drop"}, "comment": "ID_tcp"}
          ]},
          {"name": "mfwd_lan0_wan0", "rules": [
            {"proto": "tcp", "dport": ["443"], "action": {"type": "accept"}, "comment": "ID_https"}
          ]}
        ]}"#);
        assert_eq!(found(&analyze(&r)), vec![("ID_https".into(), "ID_tcp".into(), ShadowKind::Shadowed)]);
    }

    #[test]
    fn policy_nat_and_port_forwards() {
        let r = rs(r#"{"sets": [{"name": "ao_lan", "elements": ["10.0.0.0/24"]}], "chains": [
          {"name": "forward", "hook": "forward", "rules": [
            {"iif": "lan0", "oif": "wan0", "action": {"type": "jump", "chain": "mfwd_lan0_wan0"}},
            {"oif": "lan0", "daddr": {"addr": "10.0.0.10"}, "proto": "tcp", "dport": ["80"], "action": {"type": "accept"}, "comment": "MADMIN_AUTO_DNAT_pf"}
          ]},
          {"name": "mfwd_lan0_wan0", "rules": [
            {"saddr": {"set": "ao_lan"}, "action": {"type": "set_ct_mark", "value": 65536, "mask": 16711680}, "comment": "MADMIN_NATMARK_p1"},
            {"saddr": {"set": "ao_lan"}, "action": {"type": "accept"}, "comment": "ID_p1"},
            {"saddr": {"set": "ao_lan"}, "proto": "tcp", "action": {"type": "set_ct_mark", "value": 131072, "mask": 16711680}, "comment": "MADMIN_NATMARK_p2"},
            {"saddr": {"set": "ao_lan"}, "proto": "tcp", "action": {"type": "accept"}, "comment": "ID_p2"}
          ]},
          {"name": "prerouting", "hook": "prerouting", "rules": [
            {"iif": "wan0", "proto": "tcp", "dport": ["80"], "action": {"type": "dnat", "addr": "10.0.0.10"}, "comment": "ID_pf"},
            {"iif": "wan0", "proto": "tcp", "dport": ["80"], "action": {"type": "dnat", "addr": "10.0.0.11"}, "comment": "ID_pf2"}
          ]},
          {"name": "postrouting", "hook": "postrouting", "rules": [
            {"oif": "wan0", "saddr": {"set": "ao_lan"}, "action": {"type": "snat", "addr": "203.0.113.9"}, "comment": "ID_adv"},
            {"oif": "wan0", "ct_mark": {"value": 65536, "mask": 16711680}, "action": {"type": "masquerade"}, "comment": "MADMIN_AUTO_NAT_p1"}
          ]}
        ]}"#);
        assert_eq!(
            found(&analyze(&r)),
            vec![
                ("ID_pf2".into(), "ID_pf".into(), ShadowKind::Shadowed),
                ("ID_p2".into(), "ID_p1".into(), ShadowKind::ShadowedNat),
                ("MADMIN_AUTO_NAT_p1".into(), "ID_adv".into(), ShadowKind::Shadowed),
            ]
        );
    }

    #[test]
    fn interface_patterns() {
        let (eth, eth0, eth_any, wg0) = (
            IfName::try_from("eth+".to_string()).unwrap_or_else(|e| panic!("{e}")),
            IfName::try_from("eth0".to_string()).unwrap_or_else(|e| panic!("{e}")),
            IfName::try_from("eth1+".to_string()).unwrap_or_else(|e| panic!("{e}")),
            IfName::try_from("wg0".to_string()).unwrap_or_else(|e| panic!("{e}")),
        );
        assert!(if_implies(&eth0, false, &eth, false));
        assert!(if_implies(&eth_any, false, &eth, false));
        assert!(!if_implies(&eth, false, &eth0, false));
        assert!(if_implies(&wg0, false, &eth, true));
        assert!(!if_implies(&eth0, false, &eth, true));
        assert!(if_implies(&eth, true, &eth0, true));
    }
}
