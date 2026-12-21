"""
OpenVPN firewall as typed IR: the module's whole firewall (since 2.11.0
nothing else writes it). Built from the database only, no side effects;
rebuilt after every commit that touches the module's tables. For every
instance whose status is "running":

  MOD_OVPN_INPUT   -> OVPN_<id>_INPUT  port of the server, everything from the tunnel
  MOD_OVPN_FORWARD    ACCEPT -o <tun> (replies to the clients), then
                   -> OVPN_<id>_FWD    -i <tun> (server), -i <lan>/-i <tun> (client)
  MOD_OVPN_NAT     -> OVPN_<id>_NAT

  OVPN_<id>_FWD: group jumps (groups by order), the clients' remote LANs,
  site-to-site accepts, then routes + DROP (split tunnel with ACCEPT policy)
  or the default policy on the tunnel.
  OVPN_<id>_NAT: site-to-site exemptions, MASQUERADE (towards the WAN;
  private networks only with the instance's nat_lan).

The remote LAN accepts are there for every client that is not revoked.
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir, ir_vpn

MODULE_CHAINS = ("MOD_OVPN_INPUT", "MOD_OVPN_FORWARD", "MOD_OVPN_NAT")


async def run(session: AsyncSession) -> dict:
    from modules.openvpn.models import OvpnClient, OvpnGroup, OvpnGroupMember, OvpnGroupRule, OvpnInstance
    from modules.openvpn.service import OpenVPNService as svc

    out = ir_vpn.Chains("OpenVPN")
    mod_in, mod_fwd, mod_nat = MODULE_CHAINS
    for name in MODULE_CHAINS:
        out.chain(name)
    wan = svc._get_default_interface()

    instances = (await session.execute(
        select(OvpnInstance).where(OvpnInstance.status == "running")
        .order_by(OvpnInstance.created_at, OvpnInstance.id)
    )).scalars().all()
    for inst in instances:
        chain_id = inst.id[3:] if inst.id.startswith("tun") else inst.id
        chains = (f"OVPN_{chain_id}_INPUT", f"OVPN_{chain_id}_FWD", f"OVPN_{chain_id}_NAT")
        in_chain, fwd_chain, nat_chain = chains
        for name in chains:
            out.chain(name)
        iface = inst.interface

        if inst.direction == "client":
            ir_vpn.client_mode(out, inst, chains, MODULE_CHAINS)
            continue

        if inst.port:
            out.add(in_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), protocol=inst.protocol,
                                              port=str(inst.port)), f"port {inst.port}")
        out.add(in_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), in_interface=iface), f"input from {iface}")

        await ir_vpn.groups(out, session, inst, fwd_chain,
                            lambda group: svc._get_group_chain_name(chain_id, group),
                            (OvpnGroup, OvpnGroupMember, OvpnGroupRule, OvpnClient))

        clients = (await session.execute(
            select(OvpnClient).where(OvpnClient.instance_id == inst.id, OvpnClient.revoked == False)  # noqa: E712
            .order_by(OvpnClient.created_at, OvpnClient.id)
        )).scalars().all()
        for client in clients:
            for lan in client.remote_lans or []:
                out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), source=lan,
                                                   comment=f"rl_{client.name}"), f"remote LAN {lan} of {client.name}")

        ir_vpn.s2s_accepts(out, fwd_chain, inst)
        ir_vpn.forward_policy(out, fwd_chain, inst, policy_iface=iface)

        ir_vpn.s2s_accepts(out, nat_chain, inst)
        ir_vpn.subnet_nat(out, nat_chain, inst, wan)

        out.add(mod_in, lambda: ir.jump(in_chain), in_chain)
        # Replies to the clients only (ESTABLISHED,RELATED): a stateless accept
        # would let any forwarded segment open NEW connections to the clients,
        # and (ordered before the instance jump) let client-to-client traffic
        # (iif tun, oif tun) bypass the group rules and the default policy. The
        # instance chain, reached through the jump below, handles NEW. (audit lead 7)
        out.add(mod_fwd, lambda: ir.rule(action=ir.verdict("ACCEPT"), out_interface=iface,
                                         state="ESTABLISHED,RELATED"), f"replies to {iface}")
        out.add(mod_fwd, lambda: ir.jump(fwd_chain, in_interface=iface), fwd_chain)
        out.add(mod_nat, lambda: ir.jump(nat_chain), nat_chain)

    return {"chains": out.chains}
