"""The instance's name in madmind's OpenVPN events (core.events)."""
from sqlalchemy import select


async def describe(session, event: dict) -> dict:
    from modules.openvpn.models import OvpnInstance

    iid = (event.get("data") or {}).get("instance")
    if not iid:
        return {}
    name = (await session.execute(select(OvpnInstance.name).where(OvpnInstance.id == iid))).scalar_one_or_none()
    return {"instance_name": name} if name else {}
