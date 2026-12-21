"""
Tables partitioned by time (PostgreSQL `PARTITION BY RANGE (ts)`): the log
tables of blocked packets and traffic.

One partition per UTC hour, `<table>_YYYYMMDDHH`, made when the first row of
the hour arrives. Day partitions of 2.29.0 (`<table>_YYYYMMDD`) are still
read and dropped; an hour they already cover gets no partition of its own.

Old content goes a partition at a time, the oldest first:
- `drop_before`: past the retention;
- `enforce_cap`: the log tables together over a size cap, whatever their
  age, the current hour included (made again by the next row). Logging is
  never paused.
"""
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Tuple

from sqlalchemy import text

from core.timeutil import utcnow

HOUR = timedelta(hours=1)
CAPPED = ("fw_traffic_log", "fw_blocked_log")

Span = Tuple[datetime, datetime]
_spans: Dict[str, Dict[str, Span]] = {}   # table -> partition -> [start, end) (this process)


def slot(ts: datetime) -> datetime:
    """The UTC hour holding `ts`."""
    ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return ts.replace(minute=0, second=0, microsecond=0)


def name(table: str, start: datetime) -> str:
    return f"{table}_{slot(start):%Y%m%d%H}"


def span_of(table: str, part: str):
    """[start, end) of a partition from its name (hour or 2.29.0 day), or None."""
    m = re.fullmatch(rf"{re.escape(table)}_(\d{{8}})(\d{{2}})?", part)
    if not m:
        return None
    try:
        if m.group(2) is None:
            start = datetime.strptime(m.group(1), "%Y%m%d").replace(tzinfo=timezone.utc)
            return start, start + timedelta(days=1)
        start = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H").replace(tzinfo=timezone.utc)
        return start, start + HOUR
    except ValueError:
        return None


def forget() -> None:
    """After a failed write (a partition dropped meanwhile): read them again."""
    _spans.clear()


async def existing(session, table: str) -> Dict[str, Span]:
    rows = (await session.execute(text(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = :t"
    ), {"t": table})).scalars().all()
    out = {}
    for part in rows:
        span = span_of(table, part)
        if span:
            out[part] = span
    return out


async def ensure(session, table: str, timestamps: Iterable[datetime]) -> None:
    """Make the hour partitions the rows at `timestamps` go into."""
    hours = sorted({slot(ts) for ts in timestamps})
    if not hours:
        return
    if table not in _spans:
        _spans[table] = await existing(session, table)
    known = _spans[table]
    for start in hours:
        if any(a <= start < b for a, b in known.values()):
            continue
        end = start + HOUR
        part = name(table, start)
        await session.execute(text(
            f'CREATE TABLE IF NOT EXISTS "{part}" PARTITION OF "{table}" '
            f"FOR VALUES FROM ('{start.isoformat()}') TO ('{end.isoformat()}')"
        ))
        known[part] = (start, end)


async def _drop(session, table: str, part: str) -> None:
    await session.execute(text(f'DROP TABLE IF EXISTS "{part}"'))
    _spans.get(table, {}).pop(part, None)


async def drop_before(session, table: str, keep_days: int) -> int:
    """Drop the partitions entirely older than the last `keep_days` days."""
    first = utcnow() - timedelta(days=max(1, keep_days))
    dropped = 0
    for part, (_, end) in (await existing(session, table)).items():
        if end <= first:
            await _drop(session, table, part)
            dropped += 1
    return dropped


async def sizes(session, tables: Iterable[str]) -> List[Tuple[str, str, datetime, int]]:
    """(partition, table, start, bytes with indexes) of the tables' partitions."""
    out = []
    for table in tables:
        parts = await existing(session, table)
        if not parts:
            continue
        rows = (await session.execute(text(
            "SELECT relname, pg_total_relation_size(oid) FROM pg_class WHERE relname = ANY(:names)"
        ), {"names": list(parts)})).all()
        out += [(part, table, parts[part][0], int(size or 0)) for part, size in rows]
    return out


async def used(session, tables: Iterable[str] = CAPPED) -> int:
    return sum(size for *_, size in await sizes(session, tables))


async def enforce_cap(session, max_bytes: int, tables: Iterable[str] = CAPPED) -> Tuple[int, int, int]:
    """Drop the oldest partitions, whichever table and however recent, until
    the tables fit in `max_bytes`. Returns (partitions dropped, bytes freed,
    bytes used)."""
    parts = await sizes(session, tables)
    total = sum(p[3] for p in parts)
    dropped = freed = 0
    # oldest first; for the same hour the biggest first
    for part, table, _start, size in sorted(parts, key=lambda p: (p[2], -p[3])):
        if total <= max_bytes:
            break
        await _drop(session, table, part)
        total -= size
        freed += size
        dropped += 1
    return dropped, freed, total


async def store(session, model, rows: List[dict]) -> None:
    """Write log rows (dicts of `model`'s columns) in the session's
    transaction: one COPY on asyncpg, a multi-row INSERT otherwise. A log
    batch is thousands of rows: ORM objects would cost more than the rest of
    the logging together."""
    if not rows:
        return
    cols = [c.name for c in model.__table__.columns]
    conn = await session.connection()
    raw = await conn.get_raw_connection()
    driver = getattr(raw, "driver_connection", None)
    if driver is not None and hasattr(driver, "copy_records_to_table"):
        await driver.copy_records_to_table(model.__tablename__, columns=cols,
                                           records=[tuple(r.get(c) for c in cols) for r in rows])
    else:
        from sqlalchemy import insert
        await session.execute(insert(model.__table__), [{c: r.get(c) for c in cols} for r in rows])
