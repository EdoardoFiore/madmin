"""
DHCP on_startup hook.

Once on an instance upgraded from isc-dhcp-server (marker
DATA_DIR/dhcp/madmind): isc-dhcp-server stopped and disabled, and Kea's own
start at boot disabled (madmind starts it from its last configuration).
Then sends the configuration in the database to madmind (it writes
kea-dhcp4.conf and starts Kea when `service_enabled`). Idempotent: an
unchanged file is not rewritten and Kea is not reloaded.
"""
import logging

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("hook_on_startup")


async def run(session: AsyncSession):
    from modules.dhcp import sync

    await sync.migrate_units()
    try:
        reply = await sync.apply(session)
    except sync.DhcpSyncError as e:
        logger.error(f"DHCP on_startup: configuration not sent to madmind: {e}")
        return
    if reply.get("error"):
        logger.error(f"DHCP on_startup: {reply['error']}")
    else:
        logger.info(f"DHCP on_startup: configuration {'written' if reply.get('changed') else 'unchanged'}"
                    f"{', Kea started' if reply.get('started') else ''}")
