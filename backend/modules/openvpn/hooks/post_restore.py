"""
OpenVPN post_restore hook.

The restored instances go to madmind (sync.apply), which writes their
configurations and CCD files: every value of the archive is checked again
there (id, interface, port, subnet, client names and addresses, the stored
.ovpn through the import parser), an instance or client that fails is left
out and logged, and instances no longer in the database are removed.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    from modules.openvpn import sync

    # Profiles and passwords still plain (before 2.26.0, an old archive) sealed
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"OpenVPN post_restore: secrets not sealed: {e}")

    try:
        reply = await sync.apply(session)
    except sync.OvpnSyncError as e:
        logger.error(f"OpenVPN post_restore: instances not sent to madmind: {e}")
        return
    logger.info(
        f"OpenVPN post_restore: {len(reply.get('written', []))} instance(s) written, "
        f"{len(reply.get('removed', []))} removed, {len(reply.get('skipped', {}))} left out"
    )
