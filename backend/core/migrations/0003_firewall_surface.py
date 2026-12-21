"""
Firewall surface (2.7.0): rules in filter OUTPUT, nat OUTPUT, mangle and raw
are disabled; the INPUT loopback accept and final DROP become the engine's
(an INPUT without a final DROP gets an explicit ACCEPT to stay open).
See core.firewall.surface.
"""
import logging

from sqlmodel.ext.asyncio.session import AsyncSession

logger = logging.getLogger(__name__)


async def upgrade(conn):
    from core.firewall.surface import normalize

    session = AsyncSession(bind=conn, join_transaction_mode="create_savepoint")
    try:
        for warning in await normalize(session):
            logger.warning(warning)
        await session.commit()
    finally:
        await session.close()
