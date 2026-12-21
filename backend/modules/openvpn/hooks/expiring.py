"""Certificates of the OpenVPN servers close to their end (core.events, daily)."""
from sqlalchemy import select


async def run(session) -> list:
    from modules.openvpn.models import OvpnClient, OvpnInstance

    out = []
    servers = (await session.execute(select(OvpnInstance).where(OvpnInstance.direction == "server"))).scalars().all()
    for i in servers:
        for what, at in (("CA", i.ca_cert_expiry), ("server certificate", i.server_cert_expiry),
                         ("CRL", i.crl_next_update)):
            if at:
                out.append({"object": i.name, "what": f"{what} of {i.name}", "expires_at": at})
    clients = (await session.execute(select(OvpnClient).where(OvpnClient.revoked == False))).scalars().all()  # noqa: E712
    for c in clients:
        if c.cert_expiry:
            out.append({"object": c.name, "what": f"client certificate {c.name}", "expires_at": c.cert_expiry})
    return out
