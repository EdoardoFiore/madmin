"""
Accounts no longer valid (disabled in the directory, blocked in MADMIN, gone):
the VPN sessions of their clients are closed. Raises when madmind did not
answer: the core calls again until it works.
"""
from sqlalchemy import select


async def run(session, account_ids):
    from modules.openvpn import sync
    from modules.openvpn.models import OvpnClient, OvpnInstance

    rows = (await session.execute(
        select(OvpnClient.instance_id, OvpnClient.name)
        .join(OvpnInstance, OvpnInstance.id == OvpnClient.instance_id)
        .where(OvpnClient.account_id.in_(account_ids), OvpnInstance.auth_mode == "cert_password"))).all()
    await sync.disconnect([(instance, name) for instance, name in rows])
