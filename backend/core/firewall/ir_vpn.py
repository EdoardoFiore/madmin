"""
Pieces of the VPN modules' firewall IR (WireGuard, OpenVPN) that are the
same in both: client mode (a LAN gateway towards an upstream server),
groups, site-to-site, the NAT of the tunnel subnet. Each module's
hooks/firewall_ir.py assembles them in the order its iptables code leaves
the rules in.
"""
import logging
from ipaddress import ip_network
from typing import Dict, List, Optional, Tuple

from . import ir

logger = logging.getLogger(__name__)


def v4(value) -> Optional[str]:
    """An IPv4 network as text, None for anything else (IPv6, garbage)."""
    try:
        net = ip_network(str(value).strip(), strict=False)
    except (ValueError, AttributeError):
        return None
    return str(net) if net.version == 4 else None


def route_networks(routes) -> List[Tuple[str, Optional[str]]]:
    """(network, interface or None) of an instance's routes."""
    out = []
    for route in routes or []:
        network = route.get("network") if isinstance(route, dict) else route
        iface = route.get("interface") if isinstance(route, dict) else None
        if network:
            out.append((network, iface))
    return out


def module_port(value) -> Optional[str]:
    """A module rule's port (core.validation.dport: "80" or "80:90", older
    rows "80-90") as a port spec; "80:80" is the single port 80."""
    if not value:
        return None
    low, _, high = str(value).replace("-", ":").partition(":")
    return low if not high or high == low else f"{low}:{high}"


class Chains:
    """Chains being built; a rule nft cannot express is skipped and logged."""

    def __init__(self, module: str):
        self.module = module
        self.chains: Dict[str, List[dict]] = {}

    def chain(self, name: str) -> List[dict]:
        return self.chains.setdefault(name, [])

    def add(self, name: str, build, what: str) -> None:
        try:
            self.chain(name).append(build())
        except (ValueError, KeyError, TypeError) as e:
            logger.error(f"{self.module} firewall: {what} skipped (nftables): {e}")


def client_mode(out: Chains, inst, chains: Tuple[str, str, str], module_chains: Tuple[str, str, str]) -> None:
    """An instance connected to an upstream server: return traffic, LAN -> tunnel, NAT into it."""
    from core.validation import valid_ifaces
    in_chain, fwd_chain, nat_chain = chains
    mod_in, mod_fwd, mod_nat = module_chains
    iface = inst.interface
    lans = valid_ifaces(inst.client_lan_interfaces)
    out.add(in_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), in_interface=iface,
                                      state="ESTABLISHED,RELATED"), f"{iface} input")
    for lan in lans:
        out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), in_interface=lan, out_interface=iface),
                f"{lan} -> {iface}")
        out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), in_interface=iface, out_interface=lan,
                                           state="ESTABLISHED,RELATED"), f"{iface} -> {lan}")
    routes = route_networks(inst.routes)
    if inst.tunnel_mode == "split" and routes:
        for network, _ in routes:
            out.add(nat_chain, lambda: ir.rule(action={"type": "masquerade"}, destination=network,
                                               out_interface=iface), f"masquerade to {network}")
    else:
        out.add(nat_chain, lambda: ir.rule(action={"type": "masquerade"}, out_interface=iface),
                f"masquerade on {iface}")
    out.add(mod_in, lambda: ir.jump(in_chain), in_chain)
    for lan in lans:
        out.add(mod_fwd, lambda: ir.jump(fwd_chain, in_interface=lan), fwd_chain)
    out.add(mod_fwd, lambda: ir.jump(fwd_chain, in_interface=iface), fwd_chain)
    out.add(mod_nat, lambda: ir.jump(nat_chain), nat_chain)


async def groups(out: Chains, session, inst, fwd_chain: str, group_chain_name, models) -> None:
    """Group chains (rules, then back) and, in the instance forward chain, one
    jump per member, groups by `order`. models: (Group, Member, Rule, Client)."""
    from sqlalchemy import select
    Group, Member, Rule, Client = models
    rows = (await session.execute(
        select(Group).where(Group.instance_id == inst.id).order_by(Group.order, Group.id)
    )).scalars().all()
    for group in rows:
        group_chain = group_chain_name(group.id.replace(inst.id + "_", ""))
        out.chain(group_chain)
        rules = (await session.execute(
            select(Rule).where(Rule.group_id == group.id).order_by(Rule.order)
        )).scalars().all()
        for r in rules:
            dest = r.destination if r.destination and r.destination != "0.0.0.0/0" else None
            port = module_port(r.port)
            out.add(group_chain, lambda: ir.rule(action=ir.verdict(r.action), protocol=r.protocol,
                                                 destination=dest, port=port), f"rule {r.id} of group {group.id}")
        members = (await session.execute(
            select(Client).join(Member, Member.client_id == Client.id)
            .where(Member.group_id == group.id).order_by(Client.created_at, Client.id)
        )).scalars().all()
        for client in members:
            ip = client.allocated_ip.split("/")[0]
            out.add(fwd_chain, lambda: ir.jump(group_chain, source=ip), f"group jump of {client.name}")


def site_to_site_lans(inst) -> List[str]:
    return [l for l in (inst.site_to_site_lans or []) if l] if inst.site_to_site and inst.subnet else []


def s2s_accepts(out: Chains, chain: str, inst) -> None:
    """LAN <-> VPN subnet, both ways: accepted in forward, exempt from NAT in nat."""
    for lan in site_to_site_lans(inst):
        for src, dst in ((lan, inst.subnet), (inst.subnet, lan)):
            out.add(chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), source=src, destination=dst,
                                           comment=f"s2s_{inst.id}"), f"s2s {src} -> {dst}")


def forward_policy(out: Chains, fwd_chain: str, inst, policy_iface: Optional[str]) -> None:
    """End of the instance forward chain: the routes then DROP (split tunnel
    with ACCEPT policy), else the default policy (on policy_iface if given)."""
    routes = route_networks(inst.routes)
    if inst.tunnel_mode == "split" and routes and inst.firewall_default_policy == "ACCEPT":
        for network, _ in routes:
            out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), destination=network),
                    f"route {network}")
        out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("DROP")), "route enforcement")
    else:
        out.add(fwd_chain, lambda: ir.rule(action=ir.verdict(inst.firewall_default_policy),
                                           in_interface=policy_iface), f"default policy of {inst.id}")


def subnet_nat(out: Chains, nat_chain: str, inst, wan: str) -> None:
    """MASQUERADE of the tunnel subnet: towards each route (split) or the WAN."""
    from core.validation import valid_ifaces
    if not inst.subnet:
        return
    routes = route_networks(inst.routes)
    if inst.tunnel_mode == "split" and routes:
        for network, route_iface in routes:
            if route_iface and not valid_ifaces([route_iface]):
                continue
            out.add(nat_chain, lambda: ir.rule(action={"type": "masquerade"}, source=inst.subnet,
                                               destination=network, out_interface=route_iface or wan),
                    f"NAT {inst.subnet} -> {network}")
    else:
        out.add(nat_chain, lambda: ir.rule(action={"type": "masquerade"}, source=inst.subnet, out_interface=wan),
                f"NAT of {inst.subnet}")
