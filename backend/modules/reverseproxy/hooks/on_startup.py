"""
Reverse Proxy on_startup hook.

madmind sets the dedicated nginx instance up again (unit, log rotation,
certbot's hook: what an update changed), then gets the configuration of the
database (sync.apply): it rewrites what changed and starts or reloads the
instance, or keeps it stopped while the module is blocked by a port conflict.
"""
import logging
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    from core.madmind.modules import module_task
    from modules.reverseproxy import service as svc
    from modules.reverseproxy import sync

    blocked, reason = svc.is_blocked()
    if blocked:
        logger.info("Reverse Proxy on_startup: module blocked (%s), instance kept stopped", reason)
    else:
        await module_task("reverseproxy", "setup")     # what was not done is logged
    try:
        ok, msg = sync.message(await sync.apply(session))
    except sync.ProxySyncError as e:
        ok, msg = False, f"madmind: {e}"
    if ok:
        logger.info("Reverse Proxy on_startup: %s", msg)
    else:
        logger.error("Reverse Proxy on_startup: %s", msg)
    await sync.refresh_expiry(session)
