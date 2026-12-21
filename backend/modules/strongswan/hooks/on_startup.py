"""
strongSwan on_startup hook.

Once on an instance upgraded from swanctl files, removes them (sync.py).
Then sends the desired set to madmind (it loads it into charon, and again
whenever charon restarts) and initiates every enabled tunnel that has no
established IKE SA. Idempotent.
"""
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    """Load the connections through madmind and initiate the enabled tunnels."""
    from modules.strongswan import sync
    from modules.strongswan.models import IpsecTunnel

    try:
        await sync.migrate_from_swanctl()
    except Exception as e:
        logger.error(f"IPsec: swanctl files not removed: {e}", exc_info=True)

    # PSKs still plain (before 2.26.0, an old archive) sealed by madmind
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"IPsec on_startup: PSKs not sealed: {e}")

    try:
        reply = await sync.apply(session)
    except sync.IpsecSyncError as e:
        logger.error(f"IPsec: connections not sent to madmind: {e}")
        return
    if reply.get("deferred"):
        # madmind loads them as soon as charon answers; the watchdog initiates
        return

    tunnels = (await session.execute(
        select(IpsecTunnel).where(IpsecTunnel.enabled == True)  # noqa: E712
    )).scalars().all()
    live = await sync.status()
    restored = 0
    for tunnel in tunnels:
        try:
            if sync.tunnel_status(live, tunnel.id)["ike_state"] == "ESTABLISHED":
                tunnel.status = "established"
                continue
            if sync.failed(reply, tunnel.id):
                continue
            ok, reason = await sync.initiate(tunnel.id)
            if ok:
                restored += 1
                tunnel.status = "connecting"
            else:
                logger.error(f"IPsec tunnel {tunnel.name} not initiated: {reason}")
        except Exception as e:
            logger.error(f"Error restoring IPsec tunnel {tunnel.name}: {e}", exc_info=True)

    await session.commit()
    logger.info(f"strongSwan on_startup: {restored} tunnel(s) initiated ({len(tunnels)} enabled)")
