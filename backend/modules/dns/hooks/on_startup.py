"""
DNS on_startup hook.

Sends the configuration in the database to madmind (it writes the BIND9
files and starts named when `service_enabled`; it does so on its own at
boot from its last configuration). Idempotent: unchanged files are not
rewritten and named is not reloaded.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    from modules.dns import sync

    try:
        reply = await sync.apply(session)
    except sync.DnsSyncError as e:
        logger.error(f"DNS on_startup: configuration not sent to madmind: {e}")
        return
    if reply.get("error"):
        logger.error(f"DNS on_startup: {reply['error']}")
    else:
        logger.info(f"DNS on_startup: {len(reply.get('changed', []))} file(s) written"
                    f"{', named started' if reply.get('started') else ''}")
