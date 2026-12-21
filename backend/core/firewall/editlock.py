"""
One firewall change at a time, from its first write to its commit.

An apply runs inside the request's transaction, after its writes, and waits for
the `firewall:apply` lock: two changes at once could hold rows the other needs
while waiting for each other, PostgreSQL knowing only half of it. Every change
takes this lock first, then the rows, then `firewall:apply`. It belongs to the
transaction (released by its commit or rollback) and can be taken again in it.
"""
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_KEY = 7443003
_COUNTERS_KEY = 7443004
# A wait longer than this is an error instead of a request that never ends
_TIMEOUT = "60s"


async def lock_edits(session: AsyncSession) -> None:
    await session.execute(text(f"SET LOCAL lock_timeout = '{_TIMEOUT}'"))
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _KEY})


async def lock_counters(session: AsyncSession, wait: bool) -> bool:
    """
    One snapshot of the rule counters at a time, up to its commit. The counter
    rows a snapshot adds are not visible to others before that: a second one
    would add them again, wait for the first and then fail (duplicate key).

    wait=False: False when another transaction has it. Only an apply waits:
    whoever has the lock then only has to commit, while a snapshot waiting for
    an apply would hold `firewall:counters`, which the apply needs to end.
    """
    if wait:
        await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _COUNTERS_KEY})
        return True
    return bool((await session.execute(
        text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _COUNTERS_KEY})).scalar())
