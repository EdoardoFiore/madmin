//! The MADMIN firewall IR ([`madmind_api::firewall::Ruleset`]) as an nftables
//! script for `nft -f`.
//!
//! The script replaces `table inet madmin` in one transaction (add, delete,
//! define: the add makes the delete valid on a machine without the table).
//! Every value comes from a type checked when the IR was read, so it is
//! written as it is.
//!
//! IPv6 is not supported (2.39.0): no rule of the IR applies to it. The
//! input hook sends it to [`IPV6_CHAIN`] (loopback, established flows,
//! the ICMPv6 and DHCPv6 replies the machine's own IPv6 needs, then drop),
//! forward drops it, the NAT hooks let it through untouched.

use std::fmt::Write as _;

use madmind_api::firewall::{Action, AddrMatch, Chain, Hook, PortRange, RejectWith, Rule, Ruleset, RulesetError};

/// The table MADMIN owns.
pub const TABLE: &str = "madmin";

/// Comment of the IPv6 rules: the first rule of every base chain and the
/// rules of [`IPV6_CHAIN`].
pub const IPV6_COMMENT: &str = "MADMIN_IPV6";

/// The chain IPv6 reaching the machine goes to.
pub const IPV6_CHAIN: &str = madmind_api::firewall::RESERVED_NAMES[0];

/// What IPv6 may reach the machine: its own traffic (loopback, replies to
/// what it opened), the ICMPv6 that keeps a link working (errors, neighbor
/// and router discovery, MLD queries) and DHCPv6 replies. Nothing else.
fn ipv6_chain() -> String {
    format!(
        "\tchain {IPV6_CHAIN} {{\n\
         \t\tiifname \"lo\" accept comment \"{IPV6_COMMENT}\"\n\
         \t\tct state established,related accept comment \"{IPV6_COMMENT}\"\n\
         \t\ticmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, \
         mld-listener-query, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept comment \"{IPV6_COMMENT}\"\n\
         \t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment \"{IPV6_COMMENT}\"\n\
         \t\tdrop comment \"{IPV6_COMMENT}\"\n\
         \t}}\n"
    )
}

/// The first rule of a base chain: IPv6 out of MADMIN's rules.
fn ipv6_rule(hook: Hook) -> String {
    let verdict = match hook {
        Hook::Input => format!("jump {IPV6_CHAIN}"),
        Hook::Forward => "drop".into(),
        Hook::Prerouting | Hook::Postrouting => "accept".into(),
    };
    format!("meta nfproto ipv6 {verdict} comment \"{IPV6_COMMENT}\"")
}

/// Comment of the forward rule that moves established flows to the fast path.
pub const FASTPATH_COMMENT: &str = "MADMIN_FASTPATH";

/// Name of the flowtable.
pub const FLOWTABLE: &str = "fastpath";

/// Comment of the fail-closed rules ([`fail_closed`]).
pub const FAIL_CLOSED_COMMENT: &str = "MADMIN_FAIL_CLOSED";

/// The table loaded at boot when there is no ruleset to load, or it does not
/// load: nothing reaches the machine or crosses it until MADMIN applies its
/// own (loopback and established flows aside). IPv6 is treated as by the
/// managed ruleset.
pub fn fail_closed() -> String {
    format!(
        "table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         {}\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\t{}\n\
         \t\tiifname \"lo\" accept comment \"{FAIL_CLOSED_COMMENT}\"\n\
         \t\tct state established,related accept comment \"{FAIL_CLOSED_COMMENT}\"\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy drop;\n\
         \t\t{}\n\
         \t}}\n\
         }}\n",
        ipv6_chain(),
        ipv6_rule(Hook::Input),
        ipv6_rule(Hook::Forward),
    )
}

/// The nft script for `ruleset`, after [`Ruleset::check`].
pub fn compile(ruleset: &Ruleset) -> Result<String, RulesetError> {
    ruleset.check()?;
    let mut out = String::new();
    // Infallible: writing to a String
    let _ = write_script(&mut out, ruleset);
    Ok(out)
}

fn write_script(out: &mut String, ruleset: &Ruleset) -> std::fmt::Result {
    writeln!(out, "table inet {TABLE}")?;
    writeln!(out, "delete table inet {TABLE}")?;
    writeln!(out, "table inet {TABLE} {{")?;
    for set in &ruleset.sets {
        writeln!(out, "\tset {} {{", set.name)?;
        writeln!(out, "\t\ttype ipv4_addr")?;
        writeln!(out, "\t\tflags interval")?;
        writeln!(out, "\t\tauto-merge")?;
        if !set.elements.is_empty() {
            let elements: Vec<String> = set.elements.iter().map(ToString::to_string).collect();
            writeln!(out, "\t\telements = {{ {} }}", elements.join(", "))?;
        }
        writeln!(out, "\t}}")?;
    }
    let fastpath = ruleset.flowtable.as_ref().is_some_and(|f| !f.devices.is_empty());
    if let Some(ft) = ruleset.flowtable.as_ref().filter(|_| fastpath) {
        let devices: Vec<String> = ft.devices.iter().map(|d| format!("\"{d}\"")).collect();
        writeln!(out, "\tflowtable {FLOWTABLE} {{")?;
        writeln!(out, "\t\thook ingress priority filter;")?;
        writeln!(out, "\t\tdevices = {{ {} }};", devices.join(", "))?;
        writeln!(out, "\t\tcounter;")?;
        writeln!(out, "\t}}")?;
    }
    if ruleset.chains.iter().any(|c| c.hook == Some(Hook::Input)) {
        out.push_str(&ipv6_chain());
    }
    for chain in &ruleset.chains {
        write_chain(out, chain, fastpath)?;
    }
    writeln!(out, "}}")
}

fn write_chain(out: &mut String, chain: &Chain, fastpath: bool) -> std::fmt::Result {
    writeln!(out, "\tchain {} {{", chain.name)?;
    if let Some(hook) = chain.hook {
        let (kind, name, priority) = match hook {
            Hook::Input => ("filter", "input", "filter"),
            Hook::Forward => ("filter", "forward", "filter"),
            Hook::Prerouting => ("nat", "prerouting", "dstnat"),
            Hook::Postrouting => ("nat", "postrouting", "srcnat"),
        };
        writeln!(out, "\t\ttype {kind} hook {name} priority {priority}; policy accept;")?;
        writeln!(out, "\t\t{}", ipv6_rule(hook))?;
        if fastpath && hook == Hook::Forward {
            // Established only: the chains below decided on the first packets
            writeln!(
                out,
                "\t\tmeta l4proto {{ tcp, udp }} ct state established meta ipsec missing rt ipsec missing \
                 flow add @{FLOWTABLE} comment \"{FASTPATH_COMMENT}\""
            )?;
        }
    }
    for rule in &chain.rules {
        writeln!(out, "\t\t{}", rule_text(rule))?;
    }
    writeln!(out, "\t}}")
}

fn addr_text(side: &str, m: &AddrMatch) -> String {
    let op = if m.not { "!= " } else { "" };
    match (&m.set, &m.addr) {
        (Some(set), _) => format!("ip {side} {op}@{set}"),
        (None, Some(addr)) => format!("ip {side} {op}{addr}"),
        // Refused by Ruleset::check
        (None, None) => String::new(),
    }
}

fn hex(v: u32) -> String {
    format!("0x{v:08x}")
}

/// One rule as nft text.
pub fn rule_text(rule: &Rule) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(iif) = &rule.iif {
        let op = if rule.iif_not { "!= " } else { "" };
        parts.push(format!("iifname {op}\"{}\"", iif.nft_pattern()));
    }
    if let Some(oif) = &rule.oif {
        let op = if rule.oif_not { "!= " } else { "" };
        parts.push(format!("oifname {op}\"{}\"", oif.nft_pattern()));
    }
    if let Some(m) = &rule.saddr {
        parts.push(addr_text("saddr", m));
    }
    if let Some(m) = &rule.daddr {
        parts.push(addr_text("daddr", m));
    }
    match (rule.proto, rule.dport.as_slice()) {
        (Some(proto), [one]) if proto.has_ports() => parts.push(format!("{proto} dport {one}")),
        (Some(proto), ports) if proto.has_ports() && !ports.is_empty() => {
            let list: Vec<String> = ports.iter().map(ToString::to_string).collect();
            parts.push(format!("{proto} dport {{ {} }}", list.join(", ")));
        }
        (Some(proto), _) => parts.push(format!("meta l4proto {proto}")),
        (None, _) => {}
    }
    if !rule.ct_state.is_empty() {
        let states: Vec<String> = rule.ct_state.iter().map(ToString::to_string).collect();
        parts.push(format!("ct state {}", states.join(",")));
    }
    if let Some(mark) = rule.ct_mark {
        if mark.mask == u32::MAX {
            parts.push(format!("ct mark {}", hex(mark.value)));
        } else {
            parts.push(format!("ct mark and {} == {}", hex(mark.mask), hex(mark.value)));
        }
    }
    if rule.daddr_local {
        parts.push("fib daddr type local".into());
    }
    if let Some(limit) = rule.limit {
        let mut text = format!("limit rate {}/{}", limit.rate, limit.per);
        if let Some(burst) = limit.burst {
            let _ = write!(text, " burst {burst} packets");
        }
        parts.push(text);
    }
    if rule.counter {
        parts.push("counter".into());
    }
    parts.push(action_text(&rule.action));
    if let Some(comment) = &rule.comment {
        parts.push(format!("comment \"{comment}\""));
    }
    parts.join(" ")
}

fn port_suffix(port: Option<PortRange>) -> String {
    port.map(|p| format!(":{p}")).unwrap_or_default()
}

fn action_text(action: &Action) -> String {
    match action {
        Action::Accept => "accept".into(),
        Action::Drop => "drop".into(),
        Action::Return => "return".into(),
        Action::Reject { with: None } => "reject".into(),
        Action::Reject { with: Some(RejectWith::TcpReset) } => "reject with tcp reset".into(),
        Action::Reject { with: Some(with) } => {
            let kind = match with {
                RejectWith::NetUnreachable => "net-unreachable",
                RejectWith::HostUnreachable => "host-unreachable",
                RejectWith::PortUnreachable => "port-unreachable",
                RejectWith::ProtUnreachable => "prot-unreachable",
                RejectWith::NetProhibited => "net-prohibited",
                RejectWith::HostProhibited => "host-prohibited",
                RejectWith::AdminProhibited | RejectWith::TcpReset => "admin-prohibited",
            };
            format!("reject with icmp type {kind}")
        }
        Action::Jump { chain } => format!("jump {chain}"),
        Action::Log { prefix, level, group } => {
            let mut text = String::from("log");
            if let Some(prefix) = prefix {
                let _ = write!(text, " prefix \"{prefix}\"");
            }
            if let Some(level) = level {
                let _ = write!(text, " level {level}");
            }
            if let Some(group) = group {
                let _ = write!(text, " group {group}");
            }
            text
        }
        Action::Dnat { addr, port } => format!("dnat ip to {addr}{}", port_suffix(*port)),
        Action::Redirect { port: None } => "redirect".into(),
        Action::Redirect { port: Some(p) } => format!("redirect to :{p}"),
        Action::Snat { addr, to, persistent } => {
            let mut text = match to {
                Some(to) => format!("snat ip to {addr}-{to}"),
                None => format!("snat ip to {addr}"),
            };
            if *persistent {
                text.push_str(" persistent");
            }
            text
        }
        Action::Netmap { net } => format!("snat ip prefix to {net}"),
        Action::Masquerade { port: None } => "masquerade".into(),
        Action::Masquerade { port: Some(p) } => format!("masquerade to :{p}"),
        Action::SetCtMark { value, mask } => {
            format!("ct mark set ct mark and {} xor {}", hex(!mask), hex(*value))
        }
    }
}
