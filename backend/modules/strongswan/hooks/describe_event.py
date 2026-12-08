"""The tunnel's name in madmind's IPsec events (core.events)."""
from sqlalchemy import select


async def describe(session, event: dict) -> dict:
    from modules.strongswan.models import IpsecTunnel
    from modules.strongswan.service import conn_name

    conn = (event.get("data") or {}).get("connection")
    if not conn:
        return {}
    for tid, name in (await session.execute(select(IpsecTunnel.id, IpsecTunnel.name))).all():
        if conn_name(tid) == conn:
            return {"tunnel": name}
    return {}
