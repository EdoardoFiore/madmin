"""
WireGuard on_startup hook.

Sends the desired interfaces (enabled instances) to madmind, which has
already brought up its last set at boot: normally nothing changes. On the
first start after an upgrade from wg-quick, the interfaces wg-quick brought
up are taken over first. The status column follows what is live.
"""
import logging
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    from modules.wireguard.models import WgInstance
    from modules.wireguard import sync

    instances = (await session.execute(select(WgInstance))).scalars().all()
    await sync.migrate_from_wg_quick([i.interface for i in instances])
    # The NAT an instance from before 2.32.0 had becomes its nat_lan
    try:
        await sync.settle_nat_lan(session)
    except Exception as e:
        logger.error(f"WireGuard on_startup: NAT towards the LANs not settled: {e}", exc_info=True)
        await session.rollback()

    # Keys still plain (before 2.26.0, an old archive) sealed by madmind
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"WireGuard on_startup: keys not sealed: {e}")
    try:
        reply = await sync.apply(session)
    except sync.WgSyncError as e:
        logger.error(f"WireGuard on_startup: madmind did not take the interfaces: {e}")
        return
    live = await sync.status()
    for instance in instances:
        instance.status = "running" if instance.enabled and instance.interface in live else "stopped"
    await session.commit()
    logger.info(f"WireGuard on_startup: {len(live)} interface(s) up, created {reply.get('created')}, "
                f"updated {reply.get('updated')}, {len(reply.get('errors', []))} error(s)")
