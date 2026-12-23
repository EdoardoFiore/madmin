"""What the core's access profiles give in this module (access.py)."""


async def resources(session):
    from modules.openvpn import access
    return await access.resources(session)


async def sync(session, grants):
    from modules.openvpn import access
    return await access.sync(session, grants)
