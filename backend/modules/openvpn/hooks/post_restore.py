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


async def run(session: AsyncSession, files_dir=None):
    from modules.openvpn import sync

    # An archive from before 2.27.0 carries the easy-rsa files: the PKI goes
    # into the restored rows (keys sealed by madmind)
    from modules.openvpn import pki
    try:
        await pki.migrate_from_files(session, files_dir)
    except Exception as e:
        logger.error(f"OpenVPN post_restore: PKI not taken over from easy-rsa: {e}", exc_info=True)
        await session.rollback()

    # The NAT an instance from before 2.32.0 had becomes its nat_lan
    try:
        await sync.settle_nat_lan(session)
    except Exception as e:
        logger.error(f"OpenVPN post_restore: NAT towards the LANs not settled: {e}", exc_info=True)
        await session.rollback()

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
