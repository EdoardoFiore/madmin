"""
Rule addresses are objects (2.4.0): every rule's written source/destination
becomes a reference to an address object with the same value (reused or
created). The ruleset matches the same packets; the API refuses written
addresses from now on.
"""
from sqlmodel.ext.asyncio.session import AsyncSession


async def upgrade(conn):
    from core.firewall.literals import convert_all

    # A savepoint inside this step's transaction: committing the session
    # releases it, the runner commits the step with its schema version.
    session = AsyncSession(bind=conn, join_transaction_mode="create_savepoint")
    try:
        await convert_all(session)
        await session.commit()
    finally:
        await session.close()
