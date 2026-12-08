"""
The firewall ruleset as the typed IR madmind compiles to nftables
(madmind/crates/madmind-api/src/firewall.rs; MADMIN 2 phase 2).

Built-in accepts, LAN isolation and NAT-pool guard, the admin's rules, the
companions of port forwards (FORWARD accept, INPUT accept for a REDIRECT or
a DNAT to this machine, hairpin), policy NAT scoped by conntrack mark, IP
pools, FORWARD groups in section order, the modules' chains, implicit
denies. Address objects and groups become nft sets with their resolved
entries. Chain and comment names keep their iptables-era form (naming.py):
counters, the API and the UI key on them.

Nothing here touches the system: the forward section sync runs in a
savepoint that is rolled back, FQDN/geo entries come from their caches.
madmind re-checks every value; one rule this module cannot express is
skipped with its companions, so one bad row never blocks the whole ruleset.
"""
import asyncio
import ipaddress
import logging
import re
from typing import Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import addresses, naming, natpool, surface
from .models import MachineFirewallRule, ModuleChain, NatPool
from .ports import parse_port_spec

logger = logging.getLogger(__name__)

TABLE = "madmin"
_IDENT_BAD = re.compile(r"[^a-z0-9_]")
_TEXT_BAD = re.compile(r"[^A-Za-z0-9 _.:/\[\]-]")

_SET_PREFIXES = {
    addresses.AO_PREFIX: "ao_",
    addresses.AG_PREFIX: "ag_",
    addresses.RULE_SRC_PREFIX: "rs_",
    addresses.RULE_DST_PREFIX: "rd_",
}

_LOG_LEVELS = {
    "0": "emerg", "emerg": "emerg", "1": "alert", "alert": "alert", "2": "crit", "crit": "crit",
    "3": "err", "err": "err", "error": "err", "4": "warn", "warn": "warn", "warning": "warn",
    "5": "notice", "notice": "notice", "6": "info", "info": "info", "7": "debug", "debug": "debug",
}

_REJECT_WITH = {
    "tcp-reset": "tcp_reset",
    "net-unreachable": "net_unreachable",
    "host-unreachable": "host_unreachable",
    "port-unreachable": "port_unreachable",
    "proto-unreachable": "prot_unreachable",
    "prot-unreachable": "prot_unreachable",
    "net-prohibited": "net_prohibited",
    "host-prohibited": "host_prohibited",
    "admin-prohibited": "admin_prohibited",
}

_LIMIT_UNITS = {"s": "second", "m": "minute", "h": "hour", "d": "day"}

_CT_STATES = {"new", "established", "related", "invalid", "untracked"}

# Protocol names iptables -p takes, by number (madmind knows tcp/udp/icmp)
_PROTO_NUMBERS = {
    "icmp": 1, "igmp": 2, "ipip": 4, "ipencap": 4, "tcp": 6, "egp": 8, "udp": 17, "ipv6": 41,
    "gre": 47, "esp": 50, "ah": 51, "eigrp": 88, "ospf": 89, "ospfigp": 89, "pim": 103,
    "vrrp": 112, "l2tp": 115, "sctp": 132, "udplite": 136,
}


def ident(name: str) -> str:
    """An nft identifier from a MADMIN name (lowercase, [a-z0-9_])."""
    out = _IDENT_BAD.sub("_", name.lower())[:64]
    return out if out and not out[0].isdigit() else f"x_{out}"[:64]


def text(value: Optional[str], limit: int = 128) -> Optional[str]:
    """A comment or log prefix madmind accepts (unsupported characters dropped)."""
    if not value:
        return None
    cleaned = _TEXT_BAD.sub("", value)[:limit]
    return cleaned or None


def set_ident(ipset_name: str) -> str:
    for prefix, short in _SET_PREFIXES.items():
        if ipset_name.startswith(prefix):
            return ident(short + ipset_name[len(prefix):])
    return ident(ipset_name)


def addr_match(value: Optional[str]) -> Optional[dict]:
    """{"set"|"addr": ..., "not": bool} from a literal or a set:<ipset> token."""
    if not value:
        return None
    value = value.strip()
    negate = value.startswith("!")
    if negate:
        value = value[1:].strip()
    set_name = naming.parse_set(value)
    out: dict = {"set": set_ident(set_name)} if set_name else {"addr": _addr(value)}
    if negate:
        out["not"] = True
    return out


def _addr(value: str) -> str:
    """Canonical IPv4 address, network or range; ValueError otherwise."""
    if "-" in value:
        a, _, b = value.partition("-")
        first, last = ipaddress.IPv4Address(a.strip()), ipaddress.IPv4Address(b.strip())
        if last < first:
            raise ValueError(f"intervallo non valido: {value}")
        return f"{first}-{last}"
    return str(ipaddress.IPv4Network(value, strict=False)) if "/" in value else str(ipaddress.IPv4Address(value))


def _limit(rate: Optional[str], burst: Optional[int]) -> Optional[dict]:
    if not rate:
        return None
    m = re.fullmatch(r"\s*(\d+)\s*/\s*([a-z]+)\s*", rate.lower())
    if not m or m.group(2)[0] not in _LIMIT_UNITS:
        raise ValueError(f"limite non valido: {rate}")
    out = {"rate": int(m.group(1)), "per": _LIMIT_UNITS[m.group(2)[0]]}
    if burst:
        out["burst"] = int(burst)
    return out


def _states(state: Optional[str]) -> List[str]:
    if not state:
        return []
    out = []
    for s in state.lower().split(","):
        s = s.strip()
        if s not in _CT_STATES:
            raise ValueError(f"stato non valido: {s}")
        if s not in out:
            out.append(s)
    return out


def _proto(name: str) -> str:
    if name in ("tcp", "udp", "icmp") or name.isdigit():
        if name.isdigit() and not 0 <= int(name) <= 255:
            raise ValueError(f"protocollo non valido: {name}")
        return name
    if name not in _PROTO_NUMBERS:
        raise ValueError(f"protocollo non supportato: {name}")
    return str(_PROTO_NUMBERS[name])


def _ports(spec) -> List[str]:
    return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in parse_port_spec(spec)]


def _port_range(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    value = str(value).replace(":", "-").strip()
    lo, _, hi = value.partition("-")
    if not lo.isdigit() or (hi and not hi.isdigit()):
        raise ValueError(f"porta non valida: {value}")
    return value if hi and hi != lo else lo


def rule(*, action: dict, protocol: Optional[str] = None, source: Optional[str] = None,
         destination: Optional[str] = None, port=None, in_interface: Optional[str] = None,
         out_interface: Optional[str] = None, state: Optional[str] = None,
         limit_rate: Optional[str] = None, limit_burst: Optional[int] = None,
         ct_mark: Optional[Tuple[int, int]] = None, daddr_local: bool = False,
         counter: bool = True, comment: Optional[str] = None,
         in_not: bool = False, out_not: bool = False) -> dict:
    """One IR rule; ValueError for what nft cannot express (the caller skips it).
    in_not/out_not: every interface but in_interface/out_interface."""
    out: dict = {}
    if in_interface:
        out["iif"] = in_interface
        if in_not:
            out["iif_not"] = True
    if out_interface:
        out["oif"] = out_interface
        if out_not:
            out["oif_not"] = True
    if (m := addr_match(source)) is not None:
        out["saddr"] = m
    if (m := addr_match(destination)) is not None:
        out["daddr"] = m
    proto = (protocol or "").lower()
    if proto and proto != "all":
        out["proto"] = _proto(proto)
    # A port without tcp/udp is ignored (the API refuses one)
    if port and proto in ("tcp", "udp"):
        out["dport"] = _ports(port)
    if states := _states(state):
        out["ct_state"] = states
    if ct_mark is not None:
        out["ct_mark"] = {"value": ct_mark[0], "mask": ct_mark[1]}
    if daddr_local:
        out["daddr_local"] = True
    if (lim := _limit(limit_rate, limit_burst)) is not None:
        out["limit"] = lim
    if counter:
        out["counter"] = True
    if (c := text(comment)) is not None:
        out["comment"] = c
    if action.get("port") is not None and proto not in ("tcp", "udp"):
        raise ValueError("porta di NAT senza protocollo tcp/udp")
    if action["type"] == "reject" and action.get("with") == "tcp_reset" and proto != "tcp":
        raise ValueError("tcp-reset senza protocollo tcp")
    out["action"] = action
    return out


def action_of(rule_row, nat_target: Optional[Tuple[str, Dict]] = None,
              to_destination: Optional[str] = None) -> dict:
    """The IR action of a DB rule (nat_target: an IP pool's SNAT/NETMAP)."""
    name, extra = nat_target or (rule_row.action, {"to_source": rule_row.to_source})
    name = (name or "").upper()
    if name in ("ACCEPT", "DROP", "RETURN"):
        return {"type": name.lower()}
    if name == "REJECT":
        out = {"type": "reject"}
        if rule_row.reject_with:
            key = rule_row.reject_with.lower().removeprefix("icmp-")
            if key not in _REJECT_WITH:
                raise ValueError(f"reject-with non supportato: {rule_row.reject_with}")
            out["with"] = _REJECT_WITH[key]
        return out
    if name == "LOG":
        out = {"type": "log"}
        if (p := text(rule_row.log_prefix, 64)) is not None:
            out["prefix"] = p
        if rule_row.log_level:
            level = _LOG_LEVELS.get(str(rule_row.log_level).lower())
            if level is None:
                raise ValueError(f"livello di log non valido: {rule_row.log_level}")
            out["level"] = level
        return out
    if name == "DNAT":
        target = to_destination if to_destination is not None else rule_row.to_destination
        if not target:
            raise ValueError("DNAT senza destinazione interna")
        ip, port = naming.split_ip_port(target)
        out = {"type": "dnat", "addr": str(ipaddress.IPv4Address(ip))}
        if (p := _port_range(port)) is not None:
            out["port"] = p
        return out
    if name in ("REDIRECT", "MASQUERADE"):
        out = {"type": name.lower()}
        if (p := _port_range(rule_row.to_ports)) is not None:
            out["port"] = p
        return out
    if name == "SNAT":
        return snat_action(extra.get("to_source"), bool(extra.get("persistent")))
    if name == "NETMAP":
        return {"type": "netmap", "net": str(ipaddress.IPv4Network(extra["netmap_to"], strict=True))}
    raise ValueError(f"azione non supportata: {name}")


def snat_action(to_source: Optional[str], persistent: bool = False) -> dict:
    if not to_source:
        raise ValueError("SNAT senza indirizzo di uscita")
    first, _, last = to_source.partition("-")
    out = {"type": "snat", "addr": str(ipaddress.IPv4Address(first.strip()))}
    if last:
        out["to"] = str(ipaddress.IPv4Address(last.strip()))
    if persistent:
        out["persistent"] = True
    return out


def nat_target_action(target: Tuple[str, Dict]) -> dict:
    """A policy NAT companion's action: MASQUERADE, SNAT or a pool."""
    name, extra = target
    if name == "MASQUERADE":
        return {"type": "masquerade"}
    if name == "SNAT":
        return snat_action(extra.get("to_source"), bool(extra.get("persistent")))
    if name == "NETMAP":
        return {"type": "netmap", "net": str(ipaddress.IPv4Network(extra["netmap_to"], strict=True))}
    raise ValueError(f"NAT non supportato: {name}")


def _db_rule(rule_row, eff_map: Dict, pools: Dict, dnat_target: Optional[str] = None) -> dict:
    eff = eff_map.get(rule_row.id) or (None, None)
    from .orchestrator import rule_nat_target
    return rule(
        action=action_of(rule_row, rule_nat_target(rule_row, pools), dnat_target),
        protocol=rule_row.protocol,
        source=eff[0] if eff[0] is not None else rule_row.source,
        destination=eff[1] if eff[1] is not None else rule_row.destination,
        port=rule_row.port,
        in_interface=rule_row.in_interface,
        out_interface=rule_row.out_interface,
        state=rule_row.state,
        limit_rate=rule_row.limit_rate,
        limit_burst=rule_row.limit_burst,
        comment=f"ID_{rule_row.id}",
    )


def jump(chain: str, **match) -> dict:
    """A jump to `chain` (an iptables-style name is turned into an nft identifier)."""
    return rule(action={"type": "jump", "chain": ident(chain)}, counter=False, **match)


_VERDICTS = {"ACCEPT": "accept", "DROP": "drop", "RETURN": "return", "REJECT": "reject"}


def verdict(name: str) -> dict:
    """The IR action of an iptables verdict (ACCEPT, DROP, RETURN, REJECT)."""
    try:
        return {"type": _VERDICTS[(name or "").upper()]}
    except KeyError:
        raise ValueError(f"azione non supportata: {name}")


async def _sets(plan: dict, used: set) -> List[dict]:
    """nft sets for the referenced object/group/aggregate sets, with entries."""
    objects, groups, rule_sets = plan["objects"], plan["groups"], plan["rule_sets"]

    def entries_of_object(ref_key: str) -> List[str]:
        obj = objects.get(ref_key)
        return addresses._object_entries(obj) if obj else []

    def build() -> List[dict]:
        cache: Dict[str, List[str]] = {}

        def leaf(ref_key: str) -> List[str]:
            if ref_key not in cache:
                cache[ref_key] = entries_of_object(ref_key)
            return cache[ref_key]

        out = []
        for ipset_name in sorted(used):
            if ipset_name.startswith(addresses.AO_PREFIX):
                elements = leaf(ipset_name[len(addresses.AO_PREFIX):])
            elif ipset_name.startswith(addresses.AG_PREFIX):
                g = groups.get(ipset_name[len(addresses.AG_PREFIX):]) or {}
                elements = [e for k in g.get("member_object_keys", []) for e in leaf(k)] if g.get("enabled", True) else []
            else:
                elements = [e for member in rule_sets.get(ipset_name, [])
                            for e in leaf(member[len(addresses.AO_PREFIX):])]
            out.append({"name": set_ident(ipset_name), "elements": sorted(set(elements))})
        return out

    return await asyncio.to_thread(build)


# Base chain a module chain is jumped from, by its declared (table, parent)
MODULE_PARENTS = {
    ("filter", "INPUT"): "input",
    ("filter", "FORWARD"): "forward",
    ("nat", "PREROUTING"): "prerouting",
    ("nat", "POSTROUTING"): "postrouting",
}
CORE_CHAINS = {"input", "gw_excepts", "gw_protect", "forward", "prerouting", "postrouting"}


def module_part(fragments: Dict[str, dict], registered: List) -> Tuple[Dict[str, List[dict]], List[dict]]:
    """
    The modules' chains and the jumps to them, from the hooks' fragments
    ({module_id: {"chains": {name: [rules]}}}) and the module_chain rows
    (priority order). Jumps go where iptables puts them today: in INPUT after
    the LAN isolation, in FORWARD and the nat hooks before MADMIN's own rules.

    A module whose part is not self-contained (a name taken by the core or
    another module, a jump outside its own chains, an address set) is left
    out whole, with an error: half a module would be worse than none.
    """
    jumps: Dict[str, List[dict]] = {hook: [] for hook in MODULE_PARENTS.values()}
    chains: List[dict] = []
    taken = set(CORE_CHAINS)
    included: Dict[str, set] = {}
    for module_id, fragment in sorted(fragments.items()):
        names = {ident(n): rules for n, rules in fragment["chains"].items()}
        problems = []
        if len(names) != len(fragment["chains"]):
            problems.append("two chains with the same name")
        for name, rules in names.items():
            if name in taken or name.startswith("mfwd_"):
                problems.append(f"chain {name} already used")
            for rl in rules or []:
                action = rl.get("action") or {}
                if action.get("type") == "jump" and action.get("chain") not in names:
                    problems.append(f"jump from {name} to {action.get('chain')} outside the module")
                if any((rl.get(side) or {}).get("set") for side in ("saddr", "daddr")):
                    problems.append(f"address set in {name}")
        if problems:
            logger.error(f"Firewall of module {module_id} left out (nftables): {'; '.join(sorted(set(problems)))}")
            continue
        taken.update(names)
        included[module_id] = set(names)
        chains += [{"name": name, "rules": list(rules or [])} for name, rules in names.items()]
    roots = set()
    for mc in registered:
        hook = MODULE_PARENTS.get((mc.table_name, mc.parent_chain))
        name = ident(mc.chain_name)
        if hook and name in included.get(mc.module_id, ()):
            jumps[hook].append(jump(name))
            roots.add(name)
    # Only what the hooks reach is loaded (madmind refuses a chain nothing
    # jumps to: it could not be checked against its hook)
    by_name = {c["name"]: c for c in chains}
    reached, queue = set(), list(roots)
    while queue:
        name = queue.pop()
        if name in reached:
            continue
        reached.add(name)
        queue += [rl["action"]["chain"] for rl in by_name[name]["rules"]
                  if (rl.get("action") or {}).get("type") == "jump"]
    return jumps, [c for c in chains if c["name"] in reached]


async def build_ir(session: AsyncSession, orchestrator) -> dict:
    """The IR of the current configuration, modules included."""
    from .orchestrator import (
        RULE_ORDER, IMPLICIT_DENY_COMMENT, NAT_POOL_GUARD_COMMENT, dnat_forward_fields, dnat_input_fields,
        forward_groups, hairpin_masq_fields, policy_nat_fields, policy_nat_target, redirect_input_fields,
        translated_port,
    )

    topo = await orchestrator._get_interface_topology()
    rows = (await session.execute(
        select(MachineFirewallRule).where(MachineFirewallRule.enabled == True)  # noqa: E712
        .order_by(MachineFirewallRule.chain, *RULE_ORDER)
    )).scalars().all()
    eff_map, plan = await orchestrator._build_address_plan(session, rows)
    pools = {p.id: p for p in (await session.execute(select(NatPool))).scalars().all()}
    dnat_targets = await orchestrator.resolve_dnat_targets(session, rows)

    from core.modules.loader import module_loader
    registered = (await session.execute(
        select(ModuleChain).order_by(ModuleChain.priority, ModuleChain.chain_name)
    )).scalars().all()
    module_jumps, module_chains = module_part(await module_loader.collect_firewall_ir(session), registered)

    # One rule nft cannot express is skipped with its companions
    converted: Dict = {}
    for r in rows:
        if not surface.is_managed(r.table_name, r.chain):
            continue
        try:
            converted[r.id] = _db_rule(r, eff_map, pools, dnat_targets.get(r.id))
        except (ValueError, KeyError) as e:
            logger.error(f"Firewall rule {r.id} skipped (nftables): {e}")
    rules = [r for r in rows if r.id in converted]

    # Blocked packets: a rate-limited NFLOG copy before each logged DROP/REJECT
    from core.blocked import service as blocked
    blocked_settings = await blocked.get_settings(session)

    def logged(r) -> List[dict]:
        if not blocked.applies(r):
            return [converted[r.id]]
        return [blocked.log_rule(f"ID_{r.id}", converted[r.id], blocked_settings), converted[r.id]]

    # Traffic log: the connections a logging rule lets in carry its traffic id
    # in the ct mark (set before a policy's NAT mark: shadow reads the rule
    # right before an ACCEPT as its NAT mark)
    from core.traffic import service as traffic

    def marked(r, match: Optional[dict] = None) -> List[dict]:
        if not traffic.applies(r):
            return []
        return [traffic.mark_rule(r.traffic_id, match if match is not None else converted[r.id])]

    def of(table: str, chain: str):
        return [r for r in rules if r.table_name == table and r.chain == chain]

    def safe(build, what: str) -> List[dict]:
        try:
            return [build()]
        except (ValueError, KeyError) as e:
            logger.error(f"{what} skipped (nftables): {e}")
            return []

    sets: List[dict] = []
    # --- LAN isolation: each LAN interface reaches only its own addresses ---
    gw_protect: List[dict] = []
    for match in natpool.guard_matches(pools.values(), exclude=topo["local_ips"]):
        gw_protect += safe(lambda: rule(action={"type": "drop"}, destination=match, state="NEW",
                                        counter=False, comment=NAT_POOL_GUARD_COMMENT), "pool guard")
    taken = set()
    for name, ips in topo["lan_interfaces"]:
        if not ips:
            continue
        set_name = ident(f"gw_{name}")
        while set_name in taken:
            set_name = ident(f"{set_name}_")
        taken.add(set_name)
        sets.append({"name": set_name, "elements": sorted({str(ipaddress.IPv4Address(i)) for i in ips})})
        gw_protect += safe(lambda: {**rule(action={"type": "drop"}, in_interface=name, counter=False),
                                    "daddr": {"set": set_name, "not": True}, "daddr_local": True},
                           f"gateway protection of {name}")

    # --- INPUT ---
    input_rules = [jump("gw_excepts"), jump("gw_protect"), *module_jumps["input"]]
    input_rules.append(rule(action={"type": "accept"}, state="ESTABLISHED,RELATED", counter=False,
                            comment="MADMIN_BUILTIN_ESTABLISHED"))
    input_rules.append(rule(action={"type": "accept"}, in_interface="lo", counter=False,
                            comment=surface.LOOPBACK_COMMENT))
    for r in rules:
        if r.table_name != "nat":
            continue
        if r.chain == "PREROUTING" and r.action == "REDIRECT":
            fields = redirect_input_fields(r)
        elif r.action == "DNAT":
            target = dnat_targets.get(r.id)
            dest_ip = naming.split_ip_port(target)[0] if target else None
            if not dest_ip or dest_ip not in topo["local_ips"]:
                continue
            fields = dnat_input_fields(r, target)
        else:
            continue
        eff = eff_map.get(r.id)
        if eff and eff[0] is not None:
            fields["source"] = eff[0]
        companion = safe(lambda: rule(action={"type": "accept"}, comment=f"MADMIN_AUTO_RDR_{r.id}", **fields),
                         f"INPUT companion of {r.id}")
        if companion:
            input_rules += marked(r, companion[0]) + companion
    input_rules += [x for r in of("filter", "INPUT") for x in marked(r) + logged(r)]
    if blocked_settings.log_input_deny:
        input_rules.append(blocked.log_rule("input", None, blocked_settings))
    input_rules.append(rule(action={"type": "drop"}, comment=surface.INPUT_DENY_COMMENT))
    gw_excepts = [x for r in of("filter", "GW_EXCEPTIONS") for x in marked(r) + logged(r)]

    # --- FORWARD: one subchain per interface pair, in section order ---
    forward_rows = of("filter", "FORWARD")
    savepoint = await session.begin_nested()
    try:
        section_order = await orchestrator.sync_forward_sections(session)
    finally:
        await savepoint.rollback()
    groups = forward_groups(forward_rows, section_order)
    nat_policies = [r for members in groups.values() for r in members if r.policy_nat and r.action == "ACCEPT"]
    nat_marks = {r.id: (i + 1) << 16 for i, r in enumerate(nat_policies[:255])}
    mask = naming.POLICY_NAT_MARK_MASK

    forward_rules = [*module_jumps["forward"], rule(action={"type": "accept"}, state="ESTABLISHED,RELATED", counter=False,
                          comment="MADMIN_BUILTIN_ESTABLISHED")]
    subchains: List[dict] = []
    for (in_if, out_if), members in groups.items():
        if not members:
            continue
        name = ident(naming.forward_subchain_name(in_if, out_if))
        forward_rules.append(jump(name, in_interface=in_if or None, out_interface=out_if or None))
        body: List[dict] = []
        for r in members:
            body += marked(r)
            if r.id in nat_marks:
                eff = eff_map.get(r.id) or (None, None)
                body += safe(lambda: rule(
                    action={"type": "set_ct_mark", "value": nat_marks[r.id], "mask": mask},
                    protocol=r.protocol, source=eff[0] if eff[0] is not None else r.source,
                    destination=eff[1] if eff[1] is not None else r.destination, port=r.port,
                    in_interface=r.in_interface, out_interface=r.out_interface, state=r.state,
                    counter=False, comment=f"MADMIN_NATMARK_{r.id}"), f"NAT mark of {r.id}")
            body += logged(r)
        subchains.append({"name": name, "rules": body})

    for r in rules:
        if r.table_name != "nat" or r.action != "DNAT" or not dnat_targets.get(r.id):
            continue
        fields = dnat_forward_fields(r, dnat_targets[r.id])
        eff = eff_map.get(r.id)
        if eff and eff[0] is not None:
            fields["source"] = eff[0]
        companion = safe(lambda: rule(action={"type": "accept"}, comment=f"MADMIN_AUTO_DNAT_{r.id}", **fields),
                         f"FORWARD companion of {r.id}")
        if companion:
            forward_rules += marked(r, companion[0]) + companion

    # --- NAT ---
    prerouting = [*module_jumps["prerouting"], *(converted[r.id] for r in of("nat", "PREROUTING"))]
    postrouting = [*module_jumps["postrouting"], *(converted[r.id] for r in of("nat", "POSTROUTING"))]
    for r in nat_policies[:255]:
        out_if = policy_nat_fields(r)["out_interface"] or topo["wan_interface"]
        postrouting += safe(lambda: rule(action=nat_target_action(policy_nat_target(r, pools)),
                                         out_interface=out_if, ct_mark=(nat_marks[r.id], mask),
                                         comment=f"MADMIN_AUTO_NAT_{r.id}"), f"NAT of policy {r.id}")

    hairpin_pre, hairpin_post, hairpin_fwd = [], [], []
    for r in rules:
        if r.table_name != "nat" or r.action != "DNAT" or not r.hairpin:
            continue
        target = dnat_targets.get(r.id)
        if not target or not topo["lan_networks"]:
            continue
        dest_ip, dest_port = naming.split_ip_port(target)
        int_port = translated_port(dest_port) or r.port
        eff = eff_map.get(r.id)
        eff_dest = eff[1] if (eff and eff[1] is not None) else r.destination
        dest_targets = [eff_dest] if eff_dest else list(topo["wan_ips"])
        comment = f"MADMIN_AUTO_HAIRPIN_{r.id}"
        for subnet in topo["lan_networks"]:
            for dest in dest_targets:
                hairpin_pre += safe(lambda: rule(action=action_of(r, None, target), protocol=r.protocol,
                                                 source=str(subnet), destination=dest, port=r.port,
                                                 comment=comment), f"hairpin DNAT of {r.id}")
            hairpin_fwd += safe(lambda: rule(action={"type": "accept"}, protocol=r.protocol, source=str(subnet),
                                             destination=dest_ip, port=int_port, comment=comment),
                                f"hairpin FORWARD of {r.id}")
        masq = hairpin_masq_fields(r, target)
        try:
            target_addr = ipaddress.IPv4Address(dest_ip) if dest_ip else None
        except ValueError:
            target_addr = None
        subnets = [n for n in topo["lan_networks"] if target_addr and target_addr in n] or topo["lan_networks"]
        for subnet in subnets:
            hairpin_post += safe(lambda: rule(action={"type": "masquerade"}, source=str(subnet), comment=comment,
                                              **masq), f"hairpin masquerade of {r.id}")
    prerouting += hairpin_pre
    postrouting += hairpin_post
    forward_rules += hairpin_fwd
    if blocked_settings.log_forward_deny:
        forward_rules.append(blocked.log_rule("forward", None, blocked_settings))
    forward_rules.append(rule(action={"type": "drop"}, comment=IMPLICIT_DENY_COMMENT))

    # --- Address sets referenced by any rule ---
    used = set()
    for chain_rules in [input_rules, gw_excepts, gw_protect, forward_rules, prerouting, postrouting,
                        *[s["rules"] for s in subchains]]:
        for rl in chain_rules:
            for side in ("saddr", "daddr"):
                s = (rl.get(side) or {}).get("set")
                if s and not s.startswith("gw_"):
                    used.add(s)
    by_ident = {}
    for token in [t for pair in eff_map.values() for t in pair if t]:
        name = naming.parse_set(token)
        if name:
            by_ident[set_ident(name)] = name
    sets += await _sets(plan, {by_ident[s] for s in used if s in by_ident})

    out = {
        "sets": sets,
        "chains": [
            {"name": "input", "hook": "input", "rules": input_rules},
            {"name": "gw_excepts", "rules": gw_excepts},
            {"name": "gw_protect", "rules": gw_protect},
            {"name": "forward", "hook": "forward", "rules": forward_rules},
            *subchains,
            {"name": "prerouting", "hook": "prerouting", "rules": prerouting},
            {"name": "postrouting", "hook": "postrouting", "rules": postrouting},
            *module_chains,
        ],
    }
    from config import get_settings
    if get_settings().firewall_flowtable:
        from . import fastpath
        devs = await asyncio.to_thread(fastpath.devices)
        if devs:
            out["flowtable"] = {"devices": devs}
    return out
