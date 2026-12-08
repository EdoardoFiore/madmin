"""
Blocked packets (MADMIN 2.29.0).

- `log_rule()` is the IR rule put before a logged DROP/REJECT (and before
  the implicit drops when turned on): the same match, `log prefix "MB <key> "
  group 1` with the settings' rate limit. The limit sits on the log rule
  only, so it never makes the drop conditional.
- `ingest_once()` reads madmind's packets after the stored cursor
  (`blocked_read`) and stores them with the cursor in one transaction; the
  day's partition is made first.
- `cleanup()` drops the partitions past the retention.
"""
import logging
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Dict, Iterable, Optional

from sqlalchemy import select, text

from core.timeutil import utcnow

from .models import TABLE, BlockedCursor, BlockedPacket, BlockedSettings

logger = logging.getLogger("madmin.blocked")

INGEST_INTERVAL = 3
READ_MAX = 1000
NFLOG_GROUP = 1           # madmind-api firewall::NFLOG_GROUP
PREFIX = "MB "            # madmind-api blocked::PREFIX
IMPLICIT_KEYS = ("input", "forward")
_PARTITION = re.compile(rf"^{TABLE}_(\d{{8}})$")
_made: set = set()        # partitions known to exist (this process)


# --- IR -----------------------------------------------------------------------

def applies(rule_row) -> bool:
    """Whether a rule's blocked packets are logged."""
    return (bool(getattr(rule_row, "log_blocked", False)) and (rule_row.table_name or "filter") == "filter"
            and (rule_row.action or "").upper() in ("DROP", "REJECT"))


def log_rule(key: str, match: Optional[dict], settings: BlockedSettings) -> dict:
    """The log rule before a drop: `match` is the drop's IR rule (its
    action, limit, counter and comment are not copied)."""
    out = {k: v for k, v in (match or {}).items() if k not in ("action", "limit", "counter", "comment")}
    out["limit"] = {"rate": max(1, min(10_000, int(settings.rate or 1))), "per": "second",
                    "burst": max(1, min(100_000, int(settings.burst or 1)))}
    out["action"] = {"type": "log", "prefix": f"{PREFIX}{key} ", "group": NFLOG_GROUP}
    return out


async def get_settings(session) -> BlockedSettings:
    row = (await session.execute(select(BlockedSettings).where(BlockedSettings.id == 1))).scalar_one_or_none()
    if row is None:
        row = BlockedSettings(id=1)
        session.add(row)
        await session.flush()
    return row


# --- Partitions -----------------------------------------------------------------

def partition_name(day: date) -> str:
    return f"{TABLE}_{day:%Y%m%d}"


async def ensure_partitions(session, days: Iterable[date]) -> None:
    for day in sorted(set(days)):
        name = partition_name(day)
        if name in _made:
            continue
        start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        await session.execute(text(
            f'CREATE TABLE IF NOT EXISTS "{name}" PARTITION OF "{TABLE}" '
            f"FOR VALUES FROM ('{start.isoformat()}') TO ('{end.isoformat()}')"
        ))
        _made.add(name)


async def partitions(session) -> Dict[str, date]:
    rows = (await session.execute(text(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = :t"
    ), {"t": TABLE})).scalars().all()
    out = {}
    for name in rows:
        m = _PARTITION.match(name)
        if m:
            try:
                out[name] = datetime.strptime(m.group(1), "%Y%m%d").date()
            except ValueError:
                pass
    return out


async def cleanup(session) -> int:
    """Drop the days past the retention. Returns how many."""
    settings = await get_settings(session)
    keep = max(1, min(365, int(settings.retention_days or 1)))
    first = utcnow().date() - timedelta(days=keep - 1)
    dropped = 0
    for name, day in (await partitions(session)).items():
        if day < first:
            await session.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
            _made.discard(name)
            dropped += 1
    await session.commit()
    if dropped:
        logger.info(f"Blocked packets: {dropped} day(s) past retention dropped")
    return dropped


# --- Ingest ---------------------------------------------------------------------

def _ts(ms, now: datetime) -> datetime:
    """madmind's time, unless a clock jump put it outside a sane window."""
    try:
        ts = datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return now
    return ts if now - timedelta(days=1) <= ts <= now + timedelta(minutes=5) else now


def _clip(value, n: int) -> Optional[str]:
    if value is None:
        return None
    return "".join(c for c in str(value) if 32 <= ord(c) < 127)[:n] or None


def _int(value, lo: int, hi: int) -> Optional[int]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    return v if lo <= v <= hi else None


def row_of(p: dict, rules: Dict[str, tuple], now: datetime) -> Optional[BlockedPacket]:
    """A stored row of madmind's packet; `rules` maps ID_<id> to (id, chain, action)."""
    key = _clip(p.get("rule"), 64)
    src, dst = _clip(p.get("src"), 45), _clip(p.get("dst"), 45)
    if not key or not src or not dst:
        return None
    rule_id, chain, action = rules.get(key, (None, None, "DROP"))
    if key in IMPLICIT_KEYS:
        chain = key.upper()
    elif rule_id is None and key.startswith("ID_"):
        try:
            rule_id = uuid.UUID(key[3:])
        except ValueError:
            pass
    return BlockedPacket(
        ts=_ts(p.get("ts"), now), rule_key=key, rule_id=rule_id, chain=chain, action=action or "DROP",
        iif=_clip(p.get("iif"), 20), oif=_clip(p.get("oif"), 20), family=_int(p.get("family"), 4, 6) or 4,
        proto=_int(p.get("proto"), 0, 255) or 0, src=src, dst=dst, sport=_int(p.get("sport"), 0, 65535),
        dport=_int(p.get("dport"), 0, 65535), tcp_flags=_clip(p.get("tcp_flags"), 8),
        icmp_type=_int(p.get("icmp_type"), 0, 255), icmp_code=_int(p.get("icmp_code"), 0, 255),
        length=_int(p.get("len"), 0, 1 << 20) or 0,
    )


async def _rules(session, keys: set) -> Dict[str, tuple]:
    from core.firewall.models import MachineFirewallRule
    ids = []
    for k in keys:
        if k.startswith("ID_"):
            try:
                ids.append(uuid.UUID(k[3:]))
            except ValueError:
                pass
    if not ids:
        return {}
    rows = (await session.execute(
        select(MachineFirewallRule.id, MachineFirewallRule.chain, MachineFirewallRule.action)
        .where(MachineFirewallRule.id.in_(ids)))).all()
    return {f"ID_{r.id}": (r.id, r.chain, (r.action or "DROP").upper()) for r in rows}


async def ingest_once(session, client=None) -> int:
    """Store madmind's blocked packets after the cursor. Returns how many."""
    if client is None:
        from core.madmind.client import get_client
        client = get_client()
    cur = (await session.execute(select(BlockedCursor).where(BlockedCursor.id == 1))).scalar_one_or_none()
    if cur is None:
        cur = BlockedCursor(id=1)
        session.add(cur)
    params = {"after": int(cur.seq or 0), "max": READ_MAX}
    if cur.boot:
        params["boot"] = cur.boot
    reply = await client.call("blocked_read", params)
    packets = reply.get("packets") or []
    now = utcnow()
    rules = await _rules(session, {str(p.get("rule") or "") for p in packets})
    rows = [r for r in (row_of(p, rules, now) for p in packets) if r is not None]
    lost = int(reply.get("lost") or 0)
    error = _clip(reply.get("error"), 300)
    unchanged = (reply.get("boot") == cur.boot and int(reply.get("next") or 0) == cur.seq and not lost
                 and error == cur.error and int(reply.get("kernel_lost") or 0) == cur.kernel_lost)
    if not rows and unchanged:
        await session.rollback()
        return 0
    if lost:
        logger.warning(f"madmind dropped {lost} blocked packet(s) before they were read")
    if error and error != cur.error:
        logger.warning(f"madmind cannot read the blocked packets: {error}")
    await ensure_partitions(session, {r.ts.date() for r in rows})
    session.add_all(rows)
    cur.boot = reply.get("boot")
    cur.seq = int(reply.get("next") or 0)
    cur.lost = int(cur.lost or 0) + lost
    cur.kernel_lost = int(reply.get("kernel_lost") or 0)
    cur.error = error
    session.add(cur)
    try:
        await session.commit()
    except Exception:
        # a partition dropped meanwhile (cleanup): made again next time
        _made.clear()
        raise
    return len(rows)


async def ingest_loop(stop) -> None:
    """Read madmind's blocked packets every INGEST_INTERVAL s until stop()."""
    import asyncio

    from core.database import async_session_maker
    failing_since = None
    while not stop():
        try:
            async with async_session_maker() as session:
                n = await ingest_once(session)
            if failing_since is not None:
                logger.info("blocked packets read again")
                failing_since = None
            if n >= READ_MAX:
                continue
        except Exception as e:
            if failing_since is None:
                failing_since = time.monotonic()
                logger.warning(f"blocked packets not read: {e}")
        await asyncio.sleep(INGEST_INTERVAL)
