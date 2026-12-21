"""
DHCP post_restore hook.

The restored subnets, reservations and options go to madmind (sync.apply):
every value of the archive is checked again there, a subnet, reservation or
option that fails is left out and logged, and the running Kea tests the
configuration before it replaces the file.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    from modules.dhcp import sync

    try:
        reply = await sync.apply(session)
    except sync.DhcpSyncError as e:
        logger.error(f"DHCP post_restore: configuration not sent to madmind: {e}")
        return
    if reply.get("error"):
        logger.error(f"DHCP post_restore: {reply['error']}")
    logger.info(f"DHCP post_restore: {len(reply.get('skipped', {}))} subnet(s) left out")
