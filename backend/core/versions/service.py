"""
Recording, listing and comparing configuration versions.

The state document is the same typed export the backup writes (firewall rules
with object references by name, objects and groups, forward sections, IP
pools), so a version and an archive describe the configuration alike and the
diff between two versions is a diff of what an operator configured, not of
database ids.
"""
import hashlib
import json
import logging
from collections import Counter
from typing import Any, Optional

from contextvars import ContextVar
from sqlalchemy import func, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.versions.models import KINDS, STATUSES, ConfigVersion

logger = logging.getLogger(__name__)

STATE_SCHEMA = 1


def keep() -> int:
    """Versions kept (CONFIG_VERSIONS_KEEP, default 100): the oldest beyond
    are removed at the next record. Pending versions and the last confirmed
    one (what a rollback goes back to) always stay."""
    from config import get_settings
    return get_settings().config_versions_keep

# pg_advisory_xact_lock key: numbering is serialized across sessions until
# the recording transaction ends
_LOCK_KEY = 0x6D61646D696E5631  # "madminV1"

# Who is acting, set by the auth dependency for the request
current_actor: ContextVar[Optional[str]] = ContextVar("madmin_current_actor", default=None)

# Sections of the state document and how an item is named in a diff
SECTIONS = {
    "firewall.rules": lambda i: f"{i.get('chain')} {i.get('action')} {i.get('comment') or ''}".strip(),
    "firewall.objects": lambda i: i.get("name"),
    "firewall.groups": lambda i: i.get("name"),
    "firewall.sections": lambda i: f"{i.get('in_interface') or '*'} → {i.get('out_interface') or '*'}",
    "firewall.nat_pools": lambda i: i.get("name"),
}


async def snapshot(session: AsyncSession) -> dict:
    """The typed state document of the configuration in this session."""
    from core.backup.service import (
        _export_address_catalog, _export_firewall_rules, _export_forward_sections, _export_nat_pools,
    )
    catalog = await _export_address_catalog(session)
    return {
        "firewall": {
            "rules": await _export_firewall_rules(session),
            "objects": catalog["objects"],
            "groups": catalog["groups"],
            "sections": await _export_forward_sections(session),
            "nat_pools": await _export_nat_pools(session),
        },
    }


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def state_hash(state: dict) -> str:
    return hashlib.sha256(canonical(state).encode()).hexdigest()


def _section(state: dict, path: str) -> list:
    node: Any = state
    for key in path.split("."):
        node = node.get(key, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, list) else []


def diff(old: Optional[dict], new: dict) -> dict:
    """Per section: items only in `new` (added) and only in `old` (removed).

    Items have no stable id across a restore, so an edited item shows as one
    removed and one added; duplicates are counted (multiset)."""
    out = {}
    for path in SECTIONS:
        before = Counter(canonical(i) for i in _section(old or {}, path))
        after = Counter(canonical(i) for i in _section(new, path))
        added = list((after - before).elements())
        removed = list((before - after).elements())
        if added or removed:
            out[path] = {
                "added": [json.loads(i) for i in added],
                "removed": [json.loads(i) for i in removed],
            }
    return out


def summarize(changes: dict) -> dict:
    return {
        path: {
            "added": len(c["added"]),
            "removed": len(c["removed"]),
            "names": sorted({str(SECTIONS[path](i)) for i in c["added"] + c["removed"]})[:10],
        }
        for path, c in changes.items()
    }


async def latest(session: AsyncSession) -> Optional[ConfigVersion]:
    res = await session.execute(select(ConfigVersion).order_by(ConfigVersion.number.desc()).limit(1))
    return res.scalars().first()


async def record(
    session: AsyncSession,
    kind: str = "apply",
    author: Optional[str] = None,
    message: Optional[str] = None,
    state: Optional[dict] = None,
    pending_until=None,
) -> Optional[ConfigVersion]:
    """Add a version if the state differs from the latest one; None if equal.

    The state is read in `session` (the caller's, which sees its own changes
    before they are committed); the version is written and committed in a
    short transaction of its own, numbered under an advisory lock that is
    released at once. It is never tied to the caller's transaction: the
    change it describes has reached the system already, and a lock held until
    the caller commits could wait on a caller waiting for the firewall lock.

    pending_until (a datetime): the change is loaded but waits for its
    confirmation (commit-confirm, core.firewall.commit)."""
    if kind not in KINDS:
        raise ValueError(f"unknown version kind {kind!r}")
    if state is None:
        state = await snapshot(session)
    from core.database import async_session_maker
    async with async_session_maker() as own:
        version = await _insert(own, kind, author, message, state, pending_until)
        await own.commit()
    return version


async def _insert(session, kind, author, message, state, pending_until=None) -> Optional[ConfigVersion]:
    digest = state_hash(state)
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    prev = await latest(session)
    if prev is not None and prev.state_hash == digest:
        return None
    version = ConfigVersion(
        number=(prev.number + 1) if prev else 1,
        author=(author or current_actor.get() or "system")[:100],
        kind=kind,
        message=message[:500] if message else None,
        parent=prev.number if prev else None,
        state_schema=STATE_SCHEMA,
        state_hash=digest,
        state=state,
        summary=summarize(diff(prev.state if prev else None, state)),
    )
    if pending_until is not None:
        version.status = "pending"
        version.confirm_mode = "manual"
        version.confirm_deadline = pending_until
    session.add(version)
    await session.flush()
    await _prune(session, version.number)
    return version


async def record_quietly(session: AsyncSession, kind: str, **kwargs) -> Optional[ConfigVersion]:
    """record() that never fails the caller: the change is applied already and
    the version history must not be what undoes it."""
    try:
        if kwargs.get("state") is None:
            # A failing read must not leave the caller's transaction aborted
            async with session.begin_nested():
                kwargs["state"] = await snapshot(session)
        v = await record(session, kind, **kwargs)
        if v is not None:
            from core.events import service as events
            author = v.author or "system"
            events.emit("system" if author == "system" else "user", "firewall.version",
                        f"configuration version {v.number} ({v.kind}){': ' + v.message if v.message else ''}",
                        actor=None if author == "system" else author,
                        data={"number": v.number, "kind": v.kind, "status": v.status})
        return v
    except Exception as e:
        logger.error(f"Configuration version not recorded ({kind}): {e}", exc_info=True)
        return None


# --- Commit-confirm ---------------------------------------------------------

async def pending_versions(session: AsyncSession) -> list:
    res = await session.execute(
        select(ConfigVersion).where(ConfigVersion.status == "pending").order_by(ConfigVersion.number)
    )
    return list(res.scalars().all())


async def last_confirmed(session: AsyncSession) -> Optional[ConfigVersion]:
    res = await session.execute(
        select(ConfigVersion).where(ConfigVersion.status == "confirmed")
        .order_by(ConfigVersion.number.desc()).limit(1)
    )
    return res.scalars().first()


async def set_pending_deadline(deadline) -> None:
    """Every pending version shares the window madmind runs (it starts again
    with each change made while pending)."""
    from core.database import async_session_maker
    async with async_session_maker() as own:
        await own.execute(
            ConfigVersion.__table__.update().where(ConfigVersion.status == "pending")
            .values(confirm_deadline=deadline)
        )
        await own.commit()


async def resolve_pending(outcome: str) -> int:
    """Pending versions become confirmed or rolled_back. Their own short
    transaction, like record()."""
    from core.database import async_session_maker
    from core.timeutil import utcnow
    if outcome not in ("confirmed", "rolled_back"):
        raise ValueError(outcome)
    values = {"status": outcome}
    if outcome == "confirmed":
        values["confirmed_at"] = utcnow()
    async with async_session_maker() as own:
        res = await own.execute(
            ConfigVersion.__table__.update().where(ConfigVersion.status == "pending").values(**values)
        )
        await own.commit()
        return res.rowcount or 0


async def restore_state(session: AsyncSession, state: dict) -> list:
    """The firewall configuration of a state document written back to the
    database (in the caller's session, which commits): address catalog, IP
    pools, rules, forward groups, with the backup import's own checks.
    Rules get new ids (their counters start again). Returns the warnings."""
    from config import MADMIN_VERSION
    from core.backup.service import (
        _import_address_catalog, _import_firewall_rules, _import_forward_sections, _import_nat_pools,
    )
    fw = state.get("firewall") if isinstance(state, dict) else None
    if not isinstance(fw, dict):
        raise ValueError("stato senza sezione firewall")
    warnings = []
    catalog = await _import_address_catalog(
        session, data={"objects": fw.get("objects") or [], "groups": fw.get("groups") or []})
    warnings += catalog.get("warnings", [])
    warnings += await _import_nat_pools(session, data=fw.get("nat_pools") or [])
    _, rule_warnings = await _import_firewall_rules(
        session, source_version=MADMIN_VERSION, data=fw.get("rules") or [])
    warnings += rule_warnings
    await _import_forward_sections(session, data=fw.get("sections") or [])
    return warnings


async def _prune(session: AsyncSession, newest: int) -> None:
    cutoff = newest - keep()
    if cutoff <= 0:
        return
    base = await last_confirmed(session)
    q = ConfigVersion.__table__.delete().where(
        ConfigVersion.number <= cutoff, ConfigVersion.status != "pending")
    if base is not None:
        q = q.where(ConfigVersion.number != base.number)
    await session.execute(q)


async def count(session: AsyncSession) -> int:
    return (await session.execute(select(func.count()).select_from(ConfigVersion))).scalar_one()


# --- Backup ---------------------------------------------------------------

def export_row(v: ConfigVersion) -> dict:
    return {
        "number": v.number,
        "created_at": v.created_at.isoformat() if v.created_at else None,
        "author": v.author,
        "kind": v.kind,
        "message": v.message,
        "parent": v.parent,
        "state_schema": v.state_schema,
        "state": v.state,
        "status": v.status,
    }


async def export_history(session: AsyncSession) -> list:
    res = await session.execute(select(ConfigVersion).order_by(ConfigVersion.number))
    return [export_row(v) for v in res.scalars().all()]


async def import_history(session: AsyncSession, rows: Any) -> tuple[int, list]:
    """Archived history, only into an instance nobody has configured yet (its
    versions are all by "system": the install and its boots). Those are
    replaced, so a restore on a fresh install keeps the audit trail of the
    original; an instance with its own history keeps it, and the restore is a
    new version on top either way. Every field is checked; hash and summary
    are recomputed, never taken from the archive."""
    from core.timeutil import as_utc, utcnow
    from datetime import datetime

    if not isinstance(rows, list) or not rows:
        return 0, []
    by_user = (await session.execute(
        select(func.count()).select_from(ConfigVersion).where(ConfigVersion.author != "system")
    )).scalar_one()
    if by_user:
        return 0, ["Storico versioni dell'archivio non importato: l'istanza ha già il suo"]
    await session.execute(ConfigVersion.__table__.delete())
    warnings, prev_state, seen = [], None, set()
    imported = 0
    rows = sorted((r for r in rows if isinstance(r, dict) and isinstance(r.get("number"), int)),
                  key=lambda r: r["number"])
    for row in rows[-keep():]:
        try:
            number = row["number"]
            state = row["state"]
            if not isinstance(number, int) or number < 1 or number in seen or not isinstance(state, dict):
                raise ValueError("numero o stato non valido")
            kind = row.get("kind") if row.get("kind") in KINDS else "import"
            status = row.get("status") if row.get("status") in STATUSES else "confirmed"
            created = as_utc(datetime.fromisoformat(row["created_at"])) if row.get("created_at") else None
            parent = row.get("parent")
            session.add(ConfigVersion(
                number=number,
                created_at=created or utcnow(),
                author=str(row.get("author") or "system")[:100],
                kind=kind,
                message=str(row["message"])[:500] if row.get("message") else None,
                parent=parent if isinstance(parent, int) else None,
                state_schema=row.get("state_schema") if isinstance(row.get("state_schema"), int) else 1,
                state_hash=state_hash(state),
                state=state,
                summary=summarize(diff(prev_state, state)),
                status=status,
            ))
            seen.add(number)
            prev_state = state
            imported += 1
        except Exception as e:
            warnings.append(f"Versione di configurazione ignorata: {e}")
    await session.flush()
    return imported, warnings
