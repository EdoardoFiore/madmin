"""
strongSwan post_restore hook.

The restored tunnels go to charon through madmind (sync.apply): every value
of the archive is checked again there, a tunnel that fails is left out and
logged, and connections no longer in the database are unloaded.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    from modules.strongswan import sync

    # PSKs still plain (before 2.26.0, an old archive) sealed by madmind
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"IPsec post_restore: PSKs not sealed: {e}")

    try:
        reply = await sync.apply(session)
    except sync.IpsecSyncError as e:
        logger.error(f"strongSwan post_restore: connections not sent to madmind: {e}")
        return
    logger.info(
        f"strongSwan post_restore: {len(reply.get('loaded', []))} connection(s) loaded, "
        f"{len(reply.get('unloaded', []))} unloaded, {len(reply.get('skipped', {}))} left out"
    )
