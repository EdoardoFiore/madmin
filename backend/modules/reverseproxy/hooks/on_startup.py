"""
Reverse Proxy on_startup hook.

Desired-state reconciliation for the dedicated nginx instance:
- migrates installs that still have vhosts in the system nginx (shared layout
  used before the dedicated instance) and installs the instance (unit,
  logrotate, renewal hook);
- sends the configuration of the database to madmind (sync.apply), which
  rewrites what changed and starts or reloads the instance (stops it while
  the module is blocked by a port conflict).
"""
import asyncio
import logging
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    from modules.reverseproxy import service as svc
    from modules.reverseproxy import sync
    from core.services.service import SystemdService

    blocked, reason = svc.is_blocked()
    if blocked:
        logger.info("Reverse Proxy on_startup: module blocked (%s), instance kept stopped", reason)
        await _apply(sync, session)
        return

    unit = f"{svc.SERVICE_NAME}.service"
    if unit not in SystemdService.ALLOWED_SERVICES:
        SystemdService.ALLOWED_SERVICES.append(unit)

    if await asyncio.to_thread(svc.migrate_legacy_layout):
        logger.info("Reverse Proxy on_startup: legacy vhosts removed from system nginx")
    try:
        await asyncio.to_thread(svc.install_instance)
    except Exception as e:
        logger.error("Reverse Proxy on_startup: instance setup failed: %s", e)
        return

    await _apply(sync, session)


async def _apply(sync, session: AsyncSession) -> None:
    try:
        reply = await sync.apply(session)
    except sync.ProxySyncError as e:
        logger.error("Reverse Proxy on_startup: madmind: %s", e)
        return
    ok, msg = sync.message(reply)
    if ok:
        logger.info("Reverse Proxy on_startup: %s", msg)
    else:
        logger.error("Reverse Proxy on_startup: %s", msg)
