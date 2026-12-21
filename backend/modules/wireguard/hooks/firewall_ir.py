"""
WireGuard firewall as typed IR: the module's whole firewall (since 2.11.0
nothing else writes it). Built from the database only, no side effects;
rebuilt after every commit that touches the module's tables. For every
instance whose status is "running":

  MOD_WG_INPUT     -> WG_<id>_INPUT   port of the server, everything from the tunnel
  MOD_WG_FORWARD   -> WG_<id>_FWD     -i <tun> (server), -i <lan>/-i <tun> (client);
                      ACCEPT -o <tun> (server, replies to the clients)
  MOD_WG_NAT       -> WG_<id>_NAT

  WG_<id>_FWD: group jumps (groups by order), clients with overrides (and
  their remote LANs), site-to-site accepts, then routes + DROP (split tunnel
  with ACCEPT policy) or the default policy.
  WG_<id>_NAT: clients' NAT jumps, site-to-site exemptions, MASQUERADE
  (towards the WAN; private networks only with the instance's nat_lan).
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir, ir_vpn

MODULE_CHAINS = ("MOD_WG_INPUT", "MOD_WG_FORWARD", "MOD_WG_NAT")


async def run(session: AsyncSession) -> dict:
    from core.network.utils import get_default_interface
    from modules.wireguard.models import WgClient, WgGroup, WgGroupMember, WgGroupRule, WgInstance
    from modules.wireguard.service import WireGuardService as svc

    out = ir_vpn.Chains("WireGuard")
    mod_in, mod_fwd, mod_nat = MODULE_CHAINS
    for name in MODULE_CHAINS:
        out.chain(name)
    wan = get_default_interface() or "eth0"

    instances = (await session.execute(
        select(WgInstance).where(WgInstance.status == "running").order_by(WgInstance.created_at, WgInstance.id)
    )).scalars().all()
    for inst in instances:
        chain_id = inst.id[3:] if inst.id.startswith("wg_") else inst.id
        chains = (f"WG_{chain_id}_INPUT", f"WG_{chain_id}_FWD", f"WG_{chain_id}_NAT")
        in_chain, fwd_chain, nat_chain = chains
        for name in chains:
            out.chain(name)
        iface = inst.interface

        if inst.direction == "client":
            ir_vpn.client_mode(out, inst, chains, MODULE_CHAINS)
            continue

        if inst.port:
            out.add(in_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), protocol="udp", port=str(inst.port)),
                    f"port {inst.port}")
        out.add(in_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), in_interface=iface), f"input from {iface}")

        await ir_vpn.groups(out, session, inst, fwd_chain,
                            lambda group: svc._get_group_chain_name(chain_id, group),
                            (WgGroup, WgGroupMember, WgGroupRule, WgClient))

        # Clients with overrides: their own AllowedIPs, filter and NAT
        clients = (await session.execute(
            select(WgClient).where(WgClient.instance_id == inst.id).order_by(WgClient.created_at, WgClient.id)
        )).scalars().all()
        s2s_lans = [n for n in (ir_vpn.v4(l) for l in ir_vpn.site_to_site_lans(inst)) if n]
        client_nat_jumps = []
        for client in clients:
            effective = svc.get_effective_client_config(client, inst)
            allowed = effective["effective_allowed_ips"] or ""
            has_overrides = effective["has_overrides"]
            remote_lans = client.remote_lans or []
            ip = client.allocated_ip.split("/")[0]

            # NAT of what the instance rules do not cover: the override's
            # destinations, from the client and from the LANs behind it
            nat_networks = [n for n in (ir_vpn.v4(a) for a in allowed.split(",")) if n]
            if (has_overrides or remote_lans) and nat_networks:
                cnat = svc._get_client_nat_chain_name(inst.id, client.name)
                out.chain(cnat)
                for lan in s2s_lans:
                    out.add(cnat, lambda: ir.rule(action=ir.verdict("ACCEPT"), destination=lan,
                                                  comment=f"s2s_{client.name}"), f"s2s exemption of {client.name}")
                for network in nat_networks:
                    if nat := ir_vpn.nat_to(network, None, bool(inst.nat_lan), iface, wan):
                        out.chain(cnat).append(nat)
                sources = [f"{ip}/32"] + [n for n in (ir_vpn.v4(l) for l in remote_lans) if n]
                client_nat_jumps += [(src, cnat) for src in sources]

            if not has_overrides:
                continue
            cli_chain = svc._get_client_chain_name(inst.id, client.name)
            out.chain(cli_chain)
            networks = [n.strip() for n in allowed.split(",") if n.strip() and n.strip() != inst.subnet]
            if any(n in ("0.0.0.0/0", "::/0") for n in networks):
                out.add(cli_chain, lambda: ir.rule(action=ir.verdict("ACCEPT")), f"{client.name} full tunnel")
            else:
                for network in networks:
                    if ir_vpn.v4(network):
                        out.add(cli_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), destination=network),
                                f"{client.name} to {network}")
                out.add(cli_chain, lambda: ir.rule(action=ir.verdict("DROP")), f"{client.name} drop")
            out.add(fwd_chain, lambda: ir.jump(cli_chain, source=ip), f"client jump of {client.name}")
            for lan in remote_lans:
                out.add(fwd_chain, lambda: ir.rule(action=ir.verdict("ACCEPT"), source=lan,
                                                   comment=f"rl_{client.name}"), f"remote LAN {lan} of {client.name}")

        ir_vpn.s2s_accepts(out, fwd_chain, inst)
        ir_vpn.forward_policy(out, fwd_chain, inst, policy_iface=None)

        for src, cnat in client_nat_jumps:
            out.add(nat_chain, lambda: ir.jump(cnat, source=src), f"client NAT jump {src}")
        ir_vpn.s2s_accepts(out, nat_chain, inst)
        ir_vpn.subnet_nat(out, nat_chain, inst, wan)

        out.add(mod_in, lambda: ir.jump(in_chain), in_chain)
        out.add(mod_fwd, lambda: ir.jump(fwd_chain, in_interface=iface), fwd_chain)
        # Replies to the clients only (ESTABLISHED,RELATED): a stateless accept
        # would let any forwarded segment open NEW connections to the clients,
        # past the core FORWARD rules. (audit lead 7)
        out.add(mod_fwd, lambda: ir.rule(action=ir.verdict("ACCEPT"), out_interface=iface,
                                         state="ESTABLISHED,RELATED"), f"replies to {iface}")
        out.add(mod_nat, lambda: ir.jump(nat_chain), nat_chain)

    return {"chains": out.chains}
