"""The client and instance names in madmind's WireGuard events (core.events)."""
from sqlalchemy import select


async def describe(session, event: dict) -> dict:
    from modules.wireguard.models import WgClient, WgInstance

    d = event.get("data") or {}
    out = {}
    if d.get("interface"):
        name = (await session.execute(
            select(WgInstance.name).where(WgInstance.interface == d["interface"]))).scalar_one_or_none()
        if name:
            out["instance_name"] = name
    if d.get("public_key"):
        name = (await session.execute(
            select(WgClient.name).where(WgClient.public_key == d["public_key"]))).scalars().first()
        if name:
            out["client"] = name
    return out
