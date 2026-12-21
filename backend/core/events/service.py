"""
Events (MADMIN 2.28.0).

- `emit()` records an event of the backend (a user action, something the
  system did); it never blocks and never raises: rows go through a bounded
  queue written in batches (core.audit.writer), like the audit log.
- `ingest_once()` reads madmind's events after the stored cursor
  (`events_read`) and stores them with the cursor in one transaction, so a
  restart of either side neither loses nor repeats them. A module may name
  what an event is about (`modules/<id>/hooks/describe_event.py`,
  `async def describe(session, event) -> dict`, merged into its data).
- Every stored event goes to syslog when its category is chosen there.
- `cleanup()` drops events past their category's retention.
"""
import importlib.util
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import delete, select

from core.timeutil import utcnow

from .models import CATEGORIES, DEFAULT_RETENTION, LEVELS, EventCursor, EventLog, EventSettings

logger = logging.getLogger("madmin.events")

INGEST_INTERVAL = 3          # seconds between two reads of madmind's events
_MODULES_DIR = Path(__file__).resolve().parent.parent.parent / "modules"


def _clip(value, n: int) -> Optional[str]:
    if value is None:
        return None
    text = "".join(c if 32 <= ord(c) != 127 else " " for c in str(value))
    return text[:n]


def _data(data: Optional[dict]) -> dict:
    out = {}
    for k, v in (data or {}).items():
        if v is None:
            continue
        out[_clip(k, 40)] = v if isinstance(v, (int, float, bool)) else _clip(v, 300)
    return out


def _forward(row: EventLog) -> None:
    try:
        from core.audit.syslog import syslog_forwarder
        syslog_forwarder.submit_event(
            timestamp=row.timestamp, category=row.category, level=row.level, kind=row.kind,
            module=row.module, obj=row.object, actor=row.actor, client_ip=row.client_ip, message=row.message,
        )
    except Exception as e:
        logger.debug(f"event not forwarded to syslog: {e}")


def build(category: str, kind: str, message: str, *, level: str = "info", module: Optional[str] = None,
          obj: Optional[str] = None, data: Optional[dict] = None, actor: Optional[str] = None,
          client_ip: Optional[str] = None, source: str = "madmin",
          timestamp: Optional[datetime] = None) -> EventLog:
    if category not in CATEGORIES:
        raise ValueError(f"unknown event category {category!r}")
    if level not in LEVELS:
        level = "info"
    if actor is None and category == "user":
        from core.versions.service import current_actor
        actor = current_actor.get()
    return EventLog(
        timestamp=timestamp or utcnow(), category=category, level=level, kind=_clip(kind, 64),
        module=_clip(module, 40), object=_clip(obj, 200), message=_clip(message, 2000) or "",
        data=_data(data), actor=_clip(actor, 100), client_ip=_clip(client_ip, 45), source=source,
    )


def emit(category: str, kind: str, message: str, **kw) -> None:
    """Record an event (queued, written in batches). Never raises."""
    try:
        row = build(category, kind, message, **kw)
    except Exception as e:
        logger.error(f"event {kind!r} not recorded: {e}")
        return
    from core.audit.writer import event_writer
    event_writer.submit(row)
    _forward(row)


def user(kind: str, message: str, **kw) -> None:
    """A user's action (the actor is the request's user unless given)."""
    emit("user", kind, message, **kw)


def system(kind: str, message: str, **kw) -> None:
    emit("system", kind, message, **kw)


# --- madmind's events -------------------------------------------------------

_describers: dict = {}


def _describer(module: str):
    """The module's describe(session, event) hook, or None (cached)."""
    if module in _describers:
        return _describers[module]
    fn = None
    path = _MODULES_DIR / module / "hooks" / "describe_event.py"
    if module.replace("_", "").isalnum() and path.is_file():
        try:
            spec = importlib.util.spec_from_file_location(f"modules.{module}.hooks.describe_event", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, "describe", None)
        except Exception as e:
            logger.error(f"{module}: describe_event hook not loaded: {e}")
    _describers[module] = fn
    return fn


def _row_of(event: dict) -> EventLog:
    ts = datetime.fromtimestamp(int(event.get("ts") or 0) / 1000, tz=timezone.utc) if event.get("ts") else utcnow()
    return build(
        event.get("category") if event.get("category") in ("system", "module") else "system",
        event.get("kind") or "madmind.event", event.get("message") or "",
        level=event.get("level") or "info", module=event.get("module"), obj=event.get("object"),
        data=event.get("data"), source="madmind", timestamp=ts,
    )


async def ingest_once(session, client=None) -> int:
    """Store madmind's events after the cursor. Returns how many."""
    if client is None:
        from core.madmind.client import get_client
        client = get_client()
    cur = (await session.execute(select(EventCursor).where(EventCursor.id == 1))).scalar_one_or_none()
    if cur is None:
        cur = EventCursor(id=1)
        session.add(cur)
    params = {"after": int(cur.seq or 0)}
    if cur.boot:
        params["boot"] = cur.boot
    reply = await client.call("events_read", params)
    events = reply.get("events") or []
    rows = []
    for e in events:
        row = _row_of(e)
        fn = _describer(row.module) if row.module else None
        if fn is not None:
            try:
                extra = await fn(session, e)
                if extra:
                    row.data = {**row.data, **_data(extra)}
            except Exception as ex:
                logger.debug(f"{row.module}: event not described: {ex}")
        rows.append(row)
    lost = int(reply.get("lost") or 0)
    if lost:
        logger.warning(f"madmind dropped {lost} event(s) before they were read")
        rows.append(build("system", "events.lost", f"{lost} madmind event(s) lost before they were read",
                          level="warning", data={"count": lost}))
    if not rows and reply.get("boot") == cur.boot and int(reply.get("next") or 0) == cur.seq:
        await session.rollback()
        return 0
    session.add_all(rows)
    cur.boot = reply.get("boot")
    cur.seq = int(reply.get("next") or 0)
    cur.lost = int(cur.lost or 0) + lost
    session.add(cur)
    await session.commit()
    for row in rows:
        _forward(row)
    return len(rows)


async def ingest_loop(stop) -> None:
    """Read madmind's events every INGEST_INTERVAL s until stop() is true."""
    import asyncio

    from core.database import async_session_maker
    failing_since = None
    while not stop():
        try:
            async with async_session_maker() as session:
                n = await ingest_once(session)
            if failing_since is not None:
                logger.info("madmind events read again")
                failing_since = None
            if n >= 1000:
                continue   # more waiting: read again now
        except Exception as e:
            if failing_since is None:
                failing_since = time.monotonic()
                logger.warning(f"madmind events not read: {e}")
        await asyncio.sleep(INGEST_INTERVAL)


# --- Settings and retention -------------------------------------------------

async def get_settings(session) -> EventSettings:
    row = (await session.execute(select(EventSettings).where(EventSettings.id == 1))).scalar_one_or_none()
    if row is None:
        row = EventSettings(id=1)
        session.add(row)
        await session.commit()
        await session.refresh(row)
    return row


def retention_of(settings: EventSettings) -> dict:
    out = dict(DEFAULT_RETENTION)
    for k, v in (settings.retention_days or {}).items():
        if k in out:
            try:
                out[k] = max(1, min(3650, int(v)))
            except (TypeError, ValueError):
                pass
    return out


async def cleanup(session) -> int:
    """Delete events older than their category's retention."""
    days = retention_of(await get_settings(session))
    deleted = 0
    for category, n in days.items():
        cutoff = utcnow() - timedelta(days=n)
        r = await session.execute(delete(EventLog).where(EventLog.category == category,
                                                         EventLog.timestamp < cutoff))
        deleted += r.rowcount or 0
    await session.commit()
    if deleted:
        logger.info(f"Event cleanup: {deleted} event(s) past retention deleted")
    return deleted


def _version_key(v: str):
    import re
    return tuple(int(x) for x in re.findall(r"\d+", (v or "").split("+")[0])[:3])


async def record_start(session, version: str) -> None:
    """MADMIN started; a version different from the last start is an update
    (or a rollback, when lower)."""
    last = (await session.execute(
        select(EventLog).where(EventLog.kind == "madmin.started").order_by(EventLog.timestamp.desc()).limit(1)
    )).scalars().first()
    before = (last.data or {}).get("version") if last else None
    if before and before != version:
        if _version_key(version) >= _version_key(before):
            system("madmin.updated", f"MADMIN updated from {before} to {version}",
                   data={"from": before, "to": version})
        else:
            system("madmin.rolled_back", f"MADMIN back from {before} to {version}", level="warning",
                   data={"from": before, "to": version})
    system("madmin.started", f"MADMIN {version} started", data={"version": version})


# Disk and RAM: an event when usage goes over HIGH, another when it is back under LOW
USAGE_HIGH = 90.0
USAGE_LOW = 85.0
_usage_high: dict = {}


def check_usage(what: str, percent) -> None:
    try:
        p = float(percent)
    except (TypeError, ValueError):
        return
    high = _usage_high.get(what, False)
    if not high and p >= USAGE_HIGH:
        _usage_high[what] = True
        system(f"system.{what}_high", f"{what} usage {p:.0f}% (over {USAGE_HIGH:.0f}%)", level="warning",
               data={"percent": round(p, 1)})
    elif high and p < USAGE_LOW:
        _usage_high[what] = False
        system(f"system.{what}_normal", f"{what} usage back to {p:.0f}%", data={"percent": round(p, 1)})


# Certificates and CRLs close to their end, from the active modules
# (`modules/<id>/hooks/expiring.py`, `async def run(session) -> list` of
# {"object", "what", "expires_at"}), checked once a day
EXPIRING_DAYS = 30


async def check_expiring(session) -> int:
    from core.modules.models import InstalledModule

    active = (await session.execute(
        select(InstalledModule.id).where(InstalledModule.enabled == True))).scalars().all()  # noqa: E712
    now = utcnow()
    n = 0
    for module in active:
        path = _MODULES_DIR / module / "hooks" / "expiring.py"
        if not path.is_file():
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"modules.{module}.hooks.expiring", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            items = await mod.run(session)
        except Exception as e:
            logger.error(f"{module}: expiring certificates not read: {e}")
            continue
        for it in items or []:
            at = it.get("expires_at")
            if at is None:
                continue
            if at.tzinfo is None:
                at = at.replace(tzinfo=timezone.utc)
            days = (at - now).days
            if days > EXPIRING_DAYS:
                continue
            what = it.get("what") or it.get("object") or "certificate"
            if days < 0:
                emit("module", "cert.expired", f"{what} expired on {at:%Y-%m-%d}", level="error", module=module,
                     obj=it.get("object"), data={"expires_at": at.isoformat()})
            else:
                emit("module", "cert.expiring", f"{what} expires in {days} day(s)", level="warning", module=module,
                     obj=it.get("object"), data={"expires_at": at.isoformat(), "days": days})
            n += 1
    return n
