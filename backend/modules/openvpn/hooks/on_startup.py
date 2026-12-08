"""
OpenVPN on_startup hook.

Once on an instance upgraded from the files the backend wrote, removes what
madmind does not write (sync.migrate_from_files). Then sends the desired set
to madmind (it writes the configurations and starts the enabled instances;
it does so on its own at boot from its last set) and records which ones run,
which the firewall follows. Idempotent.

Also starts a daily background loop that auto-renews each server instance's CRL
before it expires. The server config uses `crl-verify`, so an expired CRL makes
OpenVPN reject every TLS handshake — clients silently can no longer connect even
though the daemon stays up. easy-rsa's default CRL validity is only 180 days.
"""
import asyncio
import logging
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from core.concurrency import spawn_background

logger = logging.getLogger("hook_on_startup")

# Daily check interval for the CRL renewal loop.
_CRL_CHECK_INTERVAL_SECONDS = 86400

# Guard so repeated module (re)loads don't spawn multiple renewal loops.
_crl_loop_started = False


async def _renew_all_crls():
    """Renew the CRL of every server instance that is close to expiry."""
    from core.database import async_session_maker
    from modules.openvpn.models import OvpnInstance
    from modules.openvpn.service import OpenVPNService

    async with async_session_maker() as session:
        result = await session.execute(
            select(OvpnInstance).where(OvpnInstance.direction == "server")
        )
        instances = result.scalars().all()

    renewed = 0
    for instance in instances:
        try:
            # Blocking subprocess work (openssl/easyrsa) off the loop.
            if await asyncio.to_thread(OpenVPNService.renew_crl_if_needed, instance.id):
                renewed += 1
                logger.info(f"Auto-renewed CRL for OpenVPN instance {instance.name} ({instance.id})")
        except Exception as e:
            logger.error(f"CRL auto-renewal failed for {instance.name} ({instance.id}): {e}", exc_info=True)

    if renewed:
        logger.info(f"OpenVPN CRL renewal: {renewed} instance(s) renewed")


async def _crl_renewal_loop():
    """Check CRL expiry daily, renewing any instance within the threshold window."""
    while True:
        try:
            await _renew_all_crls()
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"OpenVPN CRL renewal loop error: {e}", exc_info=True)
        await asyncio.sleep(_CRL_CHECK_INTERVAL_SECONDS)


async def run(session: AsyncSession):
    """Apply the instances through madmind and record which ones run."""
    global _crl_loop_started
    from modules.openvpn import sync
    from modules.openvpn.models import OvpnInstance

    try:
        await sync.migrate_from_files(session)
    except Exception as e:
        logger.error(f"OpenVPN: migration from the old files not done: {e}", exc_info=True)
        await session.rollback()

    # Profiles and passwords still plain (before 2.26.0, an old archive) sealed
    from core import vault
    try:
        await sync.seal_existing(session)
    except vault.VaultError as e:
        await session.rollback()
        logger.error(f"OpenVPN on_startup: secrets not sealed: {e}")

    try:
        reply = await sync.apply(session)
    except sync.OvpnSyncError as e:
        logger.error(f"OpenVPN: instances not sent to madmind: {e}")
        reply = None
    if reply is not None:
        live = await sync.status()
        instances = (await session.execute(select(OvpnInstance))).scalars().all()
        running = 0
        for instance in instances:
            up = sync.is_running(live, instance.id)
            instance.status = "running" if up else "stopped"
            running += up
            if instance.enabled and not up:
                logger.error(f"OpenVPN instance {instance.name} ({instance.id}) not running: "
                             f"{sync.failed(reply, instance.id) or 'unit not active'}")
        await session.commit()
        logger.info(f"OpenVPN on_startup: {running} instance(s) running "
                    f"({sum(1 for i in instances if i.enabled)} enabled)")

    # Start the daily CRL auto-renewal loop once. The first iteration also
    # upgrades any legacy 180-day CRL to the long validity window immediately.
    if not _crl_loop_started:
        _crl_loop_started = True
        spawn_background(_crl_renewal_loop(), "openvpn-crl-renewal")
        logger.info("OpenVPN CRL auto-renewal loop started (daily)")
