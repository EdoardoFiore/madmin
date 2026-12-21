"""
WireGuard post_restore hook.

The restored rows become the desired interfaces: sync.apply builds them
from the database checking every value again (rows come from the archive
without the API validators: an instance or client that fails is left out),
and madmind checks them once more. Nothing is written as a file.
"""
import logging
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    from modules.wireguard.models import WgInstance
    from modules.wireguard import sync

    # The NAT an instance from before 2.32.0 had becomes its nat_lan
    try:
        await sync.settle_nat_lan(session)
    except Exception as e:
        logger.error(f"WireGuard post_restore: NAT towards the LANs not settled: {e}", exc_info=True)
        await session.rollback()

    # Keys still plain (before 2.26.0, an old archive) sealed by madmind
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"WireGuard post_restore: keys not sealed: {e}")
    try:
        reply = await sync.apply(session)
    except sync.WgSyncError as e:
        logger.error(f"WireGuard post_restore: madmind did not take the interfaces: {e}")
        return
    live = await sync.status()
    for instance in (await session.execute(select(WgInstance))).scalars().all():
        instance.status = "running" if instance.enabled and instance.interface in live else "stopped"
    await session.commit()
    logger.info(f"WireGuard post_restore: created {reply.get('created')}, updated {reply.get('updated')}, "
                f"removed {reply.get('removed')}, left out {list(reply.get('skipped', {}))}")
