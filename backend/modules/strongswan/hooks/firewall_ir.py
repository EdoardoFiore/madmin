"""
strongSwan (IPsec) firewall as typed IR (nftables, MADMIN 2 phase 2).

Built from the database only, no side effects. Same objects as
service.py (setup_ipsec_input_rules, setup_tunnel_firewall_chains), for
every enabled Child SA of every tunnel, which is also what
prune_orphan_firewall_objects keeps:

  MOD_IPSEC_INPUT    IKE (udp 500), NAT-T (udp 4500), ESP, once a tunnel exists
  MOD_IPSEC_FORWARD  local -> remote: IPSEC_<t>_<c>_<h>_OUT, remote -> local: ..._IN
                     (one jump per subnet pair of the traffic selectors)
  IPSEC_..._OUT/_IN  the Child SA's rules for that direction, then its policy
  MOD_IPSEC_NAT      ACCEPT (no NAT) for every local/remote pair, both ways
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir, ir_vpn

INPUT_CHAIN = "MOD_IPSEC_INPUT"
FORWARD_CHAIN = "MOD_IPSEC_FORWARD"
NAT_CHAIN = "MOD_IPSEC_NAT"


def _child_rule(r) -> dict:
    port = ir_vpn.module_port(r.port)
    return ir.rule(action=ir.verdict(r.action), protocol=r.protocol, source=r.source or None,
                   destination=r.destination or None, port=port, comment=r.description or None)


async def run(session: AsyncSession) -> dict:
    from modules.strongswan.models import IpsecChildSa, IpsecTunnel, IpsecTunnelFirewallRule
    from modules.strongswan.service import StrongSwanService, chain_name, rule_token

    out = ir_vpn.Chains("IPsec")
    for name in (INPUT_CHAIN, FORWARD_CHAIN, NAT_CHAIN):
        out.chain(name)

    split = StrongSwanService._split_ts
    tunnels = (await session.execute(
        select(IpsecTunnel).order_by(IpsecTunnel.created_at, IpsecTunnel.id)
    )).scalars().all()
    # IKE, NAT-T and ESP open once there is a tunnel (iptables: on the first
    # tunnel, and never closed again)
    if tunnels:
        out.add(INPUT_CHAIN, lambda: ir.rule(action=ir.verdict("ACCEPT"), protocol="udp", port="500"), "IKE")
        out.add(INPUT_CHAIN, lambda: ir.rule(action=ir.verdict("ACCEPT"), protocol="udp", port="4500"), "NAT-T")
        out.add(INPUT_CHAIN, lambda: ir.rule(action=ir.verdict("ACCEPT"), protocol="esp"), "ESP")
    for tunnel in tunnels:
        children = (await session.execute(
            select(IpsecChildSa).where(IpsecChildSa.tunnel_id == tunnel.id, IpsecChildSa.enabled == True)  # noqa: E712
            .order_by(IpsecChildSa.name, IpsecChildSa.id)
        )).scalars().all()
        for child in children:
            token = rule_token(tunnel.id, child.id)
            chain_out, chain_in = chain_name(tunnel.id, child.id, "OUT"), chain_name(tunnel.id, child.id, "IN")
            rules = (await session.execute(
                select(IpsecTunnelFirewallRule)
                .where(IpsecTunnelFirewallRule.child_sa_id == child.id, IpsecTunnelFirewallRule.enabled == True)  # noqa: E712
                .order_by(IpsecTunnelFirewallRule.order)
            )).scalars().all()
            for chain, directions, policy in ((chain_out, ("out", "both"), child.firewall_policy_out),
                                              (chain_in, ("in", "both"), child.firewall_policy_in)):
                out.chain(chain)
                for r in rules:
                    if r.direction in directions:
                        out.add(chain, lambda: _child_rule(r), f"rule {r.id} of Child SA {child.name}")
                out.add(chain, lambda: ir.rule(action=ir.verdict(policy)), f"policy of Child SA {child.name}")

            local, remote = split(child.local_ts), split(child.remote_ts)
            for src, dst, target, suffix in [(l, r, chain_out, "_OUT") for l in local for r in remote] + \
                                            [(r, l, chain_in, "_IN") for l in local for r in remote]:
                out.add(FORWARD_CHAIN, lambda: ir.jump(target, source=src, destination=dst, comment=token + suffix),
                        f"jump of Child SA {child.name}")
            for src, dst in [(l, r) for l in local for r in remote] + [(r, l) for l in local for r in remote]:
                out.add(NAT_CHAIN, lambda: ir.rule(action=ir.verdict("ACCEPT"), source=src, destination=dst,
                                                   comment=token), f"NAT exemption of Child SA {child.name}")

    return {"chains": out.chains}
