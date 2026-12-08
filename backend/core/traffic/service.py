"""
Traffic log (MADMIN 2.30.0).

- A rule with `log_traffic` (filter ACCEPT, nat DNAT) gets a `traffic_id`
  (1..65535) once, at apply (`ensure_traffic_ids`); `mark_rule()` is the IR
  rule put before it that writes the id into ct mark bits 0x0000ffff on the
  connection's first packet.
- madmind records each marked connection when the kernel forgets it
  (`traffic_read`); `ingest_once()` stores the records with the cursor in one
  transaction, in the hour's partition, the id mapped back to its rule.
- `cleanup()` drops the hours past the retention; `enforce_cap()` keeps
  traffic + blocked packets under `max_size_gb`, the oldest hours dropped
  first (today's too); logging never stops.
"""
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from sqlalchemy import select

from core import partitions
from core.timeutil import utcnow

from .models import DEFAULT_MAX_SIZE_GB, TABLE, TrafficCursor, TrafficRecord, TrafficSettings

logger = logging.getLogger("madmin.traffic")

INGEST_INTERVAL = 3
READ_MAX = 1000
MARK_MASK = 0x0000FFFF      # madmind-api traffic::MARK_MASK
MAX_ID = 0xFFFF


# --- Rules --------------------------------------------------------------------

def applies(rule_row) -> bool:
    """Whether a rule's connections are logged (and it has its id)."""
    if not getattr(rule_row, "log_traffic", False) or not getattr(rule_row, "traffic_id", None):
        return False
    table, action = rule_row.table_name or "filter", (rule_row.action or "").upper()
    return (table == "filter" and action == "ACCEPT") or (table == "nat" and action == "DNAT")


def mark_rule(traffic_id: int, match: dict) -> dict:
    """The rule before an accept: the same match, the id into the ct mark."""
    out = {k: v for k, v in (match or {}).items() if k not in ("action", "counter", "comment")}
    out["action"] = {"type": "set_ct_mark", "value": int(traffic_id) & MARK_MASK, "mask": MARK_MASK}
    return out


async def ensure_traffic_ids(session) -> int:
    """Give a traffic id to every logging rule without one: the next free
    after the last one given, wrapping after 65535 (a freed id comes back
    as late as possible). Returns how many were given."""
    from core.firewall.models import MachineFirewallRule
    rows = (await session.execute(
        select(MachineFirewallRule).where(MachineFirewallRule.log_traffic == True)  # noqa: E712
    )).scalars().all()
    missing = [r for r in rows if not r.traffic_id]
    if not missing:
        return 0
    used = set((await session.execute(
        select(MachineFirewallRule.traffic_id).where(MachineFirewallRule.traffic_id.is_not(None))
    )).scalars().all())
    settings = await get_settings(session)
    last = int(settings.last_traffic_id or 0) % MAX_ID
    given = 0
    for r in sorted(missing, key=lambda x: (x.created_at or utcnow(), str(x.id))):
        if len(used) >= MAX_ID:
            logger.error("Traffic log: no traffic id left (65535 in use)")
            break
        candidate = last % MAX_ID + 1
        while candidate in used:
            candidate = candidate % MAX_ID + 1
        r.traffic_id = last = candidate
        used.add(candidate)
        session.add(r)
        given += 1
    settings.last_traffic_id = last
    session.add(settings)
    await session.flush()
    return given


async def get_settings(session) -> TrafficSettings:
    row = (await session.execute(select(TrafficSettings).where(TrafficSettings.id == 1))).scalar_one_or_none()
    if row is None:
        row = TrafficSettings(id=1)
        session.add(row)
        await session.flush()
    return row


async def cleanup(session) -> int:
    settings = await get_settings(session)
    dropped = await partitions.drop_before(session, TABLE, max(1, min(365, int(settings.retention_days or 1))))
    await session.commit()
    if dropped:
        logger.info(f"Traffic log: {dropped} partition(s) past retention dropped")
    return dropped


CAP_INTERVAL = 300
EXPIRE_INTERVAL = 60
MIN_SIZE_GB, MAX_SIZE_GB = 0.1, 1000.0


def max_bytes(settings: TrafficSettings) -> int:
    gb = float(settings.max_size_gb or DEFAULT_MAX_SIZE_GB)
    return int(min(MAX_SIZE_GB, max(MIN_SIZE_GB, gb)) * (1 << 30))


async def enforce_cap(session) -> int:
    """Keep the traffic and blocked packets logs under the size cap, the
    oldest hours dropped first. Returns how many partitions were dropped."""
    settings = await get_settings(session)
    limit = max_bytes(settings)
    dropped, freed, _used = await partitions.enforce_cap(session, limit)
    await session.commit()
    if dropped:
        gb = f"{limit / (1 << 30):g}"
        logger.info(f"Logs: {dropped} oldest hour(s) dropped ({freed >> 20} MB) to stay under {gb} GB")
        from core.events import service as events
        events.system("logs.size_cap_dropped", f"oldest traffic/blocked logs dropped to stay under {gb} GB",
                      data={"mb": str(freed >> 20), "limit": gb})
    return dropped


async def expire_logs(session) -> int:
    """Turn off the traffic log of the rules past their `log_traffic_until`
    and load the firewall without their marks. Returns how many."""
    from core.events import service as events
    from core.firewall.models import MachineFirewallRule
    from core.firewall.orchestrator import firewall_orchestrator
    rows = (await session.execute(
        select(MachineFirewallRule).where(MachineFirewallRule.log_traffic == True,  # noqa: E712
                                          MachineFirewallRule.log_traffic_until.is_not(None),
                                          MachineFirewallRule.log_traffic_until <= utcnow())
    )).scalars().all()
    if not rows:
        return 0
    for r in rows:
        r.log_traffic = False
        r.log_traffic_until = None
        r.updated_at = utcnow()
        session.add(r)
    await session.flush()
    await firewall_orchestrator.apply_rules(session)
    await session.commit()
    for r in rows:
        logger.info(f"Traffic log of rule {r.id} turned off (its time was up)")
        events.system("firewall.traffic_log_expired", "traffic log of a rule turned off at its end time",
                      obj=r.comment or str(r.id), data={"rule": r.comment or str(r.id)})
    return len(rows)


async def cap_loop(stop) -> None:
    """Every EXPIRE_INTERVAL s the traffic logs past their end are turned off;
    every CAP_INTERVAL s the retention and size cap of the logs run."""
    import asyncio

    from core.database import async_session_maker
    last_cap = 0.0
    while not stop():
        try:
            async with async_session_maker() as session:
                await expire_logs(session)
        except Exception as e:
            logger.warning(f"traffic log ends not checked: {e}")
        if time.monotonic() - last_cap >= CAP_INTERVAL:
            last_cap = time.monotonic()
            try:
                from core.blocked import service as blocked
                async with async_session_maker() as session:
                    await blocked.cleanup(session)
                    await cleanup(session)
                    await enforce_cap(session)
            except Exception as e:
                logger.warning(f"log size cap not checked: {e}")
        await asyncio.sleep(EXPIRE_INTERVAL)


# --- Ingest ---------------------------------------------------------------------

def _ms(value) -> Optional[datetime]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    try:
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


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


def row_of(rec: dict, rules: Dict[int, uuid.UUID], now: datetime) -> Optional[dict]:
    """The row (TrafficRecord columns) of madmind's record; `rules` maps
    traffic ids to rules."""
    src, dst = _clip(rec.get("src"), 45), _clip(rec.get("dst"), 45)
    tid = _int(rec.get("rule"), 1, MAX_ID)
    if not src or not dst or tid is None:
        return None
    end = _ms(rec.get("end"))
    if end is None or not (now - timedelta(days=1) <= end <= now + timedelta(minutes=5)):
        end = now
    start = _ms(rec.get("start"))
    if start is not None and not (end - timedelta(days=365) <= start <= end):
        start = None
    big = 1 << 62
    return dict(
        id=uuid.uuid4(), ts=end, start=start, duration_ms=int((end - start).total_seconds() * 1000) if start else None,
        traffic_id=tid, rule_id=rules.get(tid), proto=_int(rec.get("proto"), 0, 255) or 0, src=src, dst=dst,
        sport=_int(rec.get("sport"), 0, 65535), dport=_int(rec.get("dport"), 0, 65535),
        icmp_type=_int(rec.get("icmp_type"), 0, 255),
        snat=_clip(rec.get("snat"), 45), snat_port=_int(rec.get("snat_port"), 0, 65535),
        dnat=_clip(rec.get("dnat"), 45), dnat_port=_int(rec.get("dnat_port"), 0, 65535),
        packets_out=_int(rec.get("packets_out"), 0, big), bytes_out=_int(rec.get("bytes_out"), 0, big),
        packets_in=_int(rec.get("packets_in"), 0, big), bytes_in=_int(rec.get("bytes_in"), 0, big),
        replied=bool(rec.get("replied")), offloaded=bool(rec.get("offloaded")),
    )


async def _rules(session) -> Dict[int, uuid.UUID]:
    from core.firewall.models import MachineFirewallRule
    rows = (await session.execute(
        select(MachineFirewallRule.traffic_id, MachineFirewallRule.id)
        .where(MachineFirewallRule.traffic_id.is_not(None)))).all()
    return {int(t): i for t, i in rows}


_stored = 0   # rows stored since the last take_stored() (dashboard)


def take_stored() -> int:
    """Rows stored since the previous call."""
    global _stored
    n, _stored = _stored, 0
    return n


async def ingest_once(session, client=None) -> int:
    """Store madmind's traffic records after the cursor. Returns how many."""
    if client is None:
        from core.madmind.client import get_client
        client = get_client()
    cur = (await session.execute(select(TrafficCursor).where(TrafficCursor.id == 1))).scalar_one_or_none()
    if cur is None:
        cur = TrafficCursor(id=1)
        session.add(cur)
    params = {"after": int(cur.seq or 0), "max": READ_MAX}
    if cur.boot:
        params["boot"] = cur.boot
    reply = await client.call("traffic_read", params)
    records = reply.get("records") or []
    now = utcnow()
    rules = await _rules(session) if records else {}
    rows = [r for r in (row_of(x, rules, now) for x in records) if r is not None]
    lost = int(reply.get("lost") or 0)
    error = _clip(reply.get("error"), 300)
    state = (int(reply.get("kernel_lost") or 0), bool(reply.get("accounting")), bool(reply.get("timestamps")))
    unchanged = (reply.get("boot") == cur.boot and int(reply.get("next") or 0) == cur.seq and not lost
                 and error == cur.error and state == (cur.kernel_lost, cur.accounting, cur.timestamps))
    if not rows and unchanged:
        await session.rollback()
        return 0
    if lost:
        logger.warning(f"madmind dropped {lost} traffic record(s) before they were read")
    if error and error != cur.error:
        logger.warning(f"madmind cannot read conntrack events: {error}")
    await partitions.ensure(session, TABLE, [r["ts"] for r in rows])
    await partitions.store(session, TrafficRecord, rows)
    cur.boot = reply.get("boot")
    cur.seq = int(reply.get("next") or 0)
    cur.lost = int(cur.lost or 0) + lost
    cur.kernel_lost, cur.accounting, cur.timestamps = state
    cur.error = error
    session.add(cur)
    try:
        await session.commit()
    except Exception:
        partitions.forget()
        raise
    global _stored
    _stored += len(rows)
    return len(rows)


async def ingest_loop(stop) -> None:
    """Read madmind's traffic records every INGEST_INTERVAL s until stop()."""
    import asyncio

    from core.database import async_session_maker
    failing_since = None
    while not stop():
        try:
            async with async_session_maker() as session:
                n = await ingest_once(session)
            if failing_since is not None:
                logger.info("traffic records read again")
                failing_since = None
            if n >= READ_MAX:
                continue
        except Exception as e:
            if failing_since is None:
                failing_since = time.monotonic()
                logger.warning(f"traffic records not read: {e}")
        await asyncio.sleep(INGEST_INTERVAL)
