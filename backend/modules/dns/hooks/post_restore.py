"""
DNS post_restore hook.

The restored settings, zones and records go to madmind (sync.apply): every
value of the archive is checked again there, a zone or record that fails is
left out and logged, and the files are checked by named-checkconf /
named-checkzone before named reads them.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    from modules.dns import sync

    try:
        reply = await sync.apply(session)
    except sync.DnsSyncError as e:
        logger.error(f"DNS post_restore: configuration not sent to madmind: {e}")
        return
    if reply.get("error"):
        logger.error(f"DNS post_restore: {reply['error']}")
    logger.info(f"DNS post_restore: {len(reply.get('changed', []))} file(s) written, "
                f"{len(reply.get('skipped', {}))} zone(s) left out")
