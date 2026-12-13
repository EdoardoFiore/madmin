"""
Automatic updates (protocol "Automatic updates"): the releases of the
repository's signed index this instance installs by itself.

Only with a repository (managed, presence, disconnected: updates.source())
and a valid index; only what the index lists, not withdrawn, newer than the
installed release and of an allowed channel (updates.channel()). A
standalone instance with a custom repository decides itself: security
releases only with check "security_auto", never the end of support (a banner
only), no ring or hold from a manager:

- security: the newest release with security != none, in the first night
  window on or after its published_at + ring days;
- end of support: once the installed release is past supported_until +
  EOL_GRACE_DAYS (or the date the customer postponed it to, once, by
  EOL_POSTPONE_DAYS), the newest release, in the next window.

The window is the time of the instance's automatic OS updates (the
apt-daily-upgrade drop-in the manager writes, 03:00 local time without one),
plus minutes spread per instance and release. A window missed by more than
MISSED_AFTER (the machine was off) moves to the next one. The ring comes from
the manager (answer.updates, kept in autoupdate.json), else
protocol.update_ring(instance id); a release the manager holds waits, at most
UPDATE_HOLD_MAX_DAYS after its publication.

Each release is tried once: a failed or rolled back update is not retried (a
newer release will be); a release the repository does not have (404) is
skipped for UNAVAILABLE_FOR and the next one is planned. The installation is
update.install, the same path as a command from the manager: madmind and
madmin-update check the release against the index again, as root.

State, in DATA_DIR/manager (not in configuration backups): autoupdate.json
{planned, last, attempts, unavailable}, written only by the background task;
rollout.json, the manager's answer.updates; the postponement in policy.json
(policy.postpone_eol, the local API). Reported as state.autoupdate {planned,
last}.
"""
import asyncio
import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from config import MADMIN_VERSION, build_info

from . import identity as ident, policy, protocol, updates

logger = logging.getLogger("madmin.manager.autoupdate")

FILE = "autoupdate.json"
ROLLOUT_FILE = "rollout.json"
TICK = 300
MISSED_AFTER = timedelta(hours=6)
UNAVAILABLE_FOR = 24 * 3600
DEFAULT_TIME = "03:00"
DAY = 86400


# --- State ---

def _load() -> dict:
    raw = ident.read_file(FILE)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    for key in ("attempts", "unavailable"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    return data


def _save(data: dict) -> None:
    ident.write_private(FILE, json.dumps(data, indent=2).encode())


def rollout() -> dict:
    """{ring, hold} the manager last sent (answer.updates), {} without one."""
    raw = ident.read_file(ROLLOUT_FILE)
    try:
        parsed = protocol.parse_updates(json.loads(raw)) if raw else None
    except ValueError:
        parsed = None
    return parsed or {}


def set_rollout(raw) -> None:
    """answer.updates from the manager: kept when it changes."""
    parsed = protocol.parse_updates(raw)
    if parsed is not None and parsed != rollout():
        ident.write_private(ROLLOUT_FILE, json.dumps(parsed).encode())


# --- Plan ---

def instance_key() -> str:
    try:
        identity = ident.load_identity()
    except ident.ManagerIdentityError:
        identity = None
    if identity is not None:
        return identity.instance_id
    repo = ident.load_repo()
    if (repo or {}).get("instance_id"):
        return repo["instance_id"]
    # standalone: no instance id; the machine's, so instances do not share a ring
    try:
        with open("/etc/machine-id") as f:
            machine = f.read().strip()
    except OSError:
        machine = ""
    return f"standalone-{hashlib.sha256(machine.encode()).hexdigest()[:16]}" if machine else "standalone"


def ring(sent: Optional[dict] = None) -> int:
    sent = rollout() if sent is None else sent
    if isinstance(sent.get("ring"), int):
        return sent["ring"]
    return protocol.update_ring(instance_key())


def _window() -> tuple[int, int, object]:
    """(hour, minute, tz) of the night window."""
    from .osactions import autoupdate_window
    try:
        state = autoupdate_window()
    except Exception:   # never let a broken drop-in stop the updates
        state = {}
    hh, mm = (state.get("time") or DEFAULT_TIME).split(":")[:2]
    tz = None
    if state.get("tz"):
        try:
            tz = ZoneInfo(state["tz"])
        except (ZoneInfoNotFoundError, ValueError):
            tz = None
    return int(hh), int(mm), tz or datetime.now().astimezone().tzinfo


def spread(release_id: str) -> int:
    """Minutes after the window's start: the same for a release on this instance."""
    return int(hashlib.sha256(f"{instance_key()}/{release_id}".encode()).hexdigest()[:8], 16) % 60


def next_window(after: datetime, release_id: str, window=None) -> datetime:
    """The first window start (+ spread) at or after `after`."""
    hh, mm, tz = window or _window()
    local = after.astimezone(tz)
    at = local.replace(hour=hh, minute=mm, second=0, microsecond=0) + timedelta(minutes=spread(release_id))
    if at < local:
        at += timedelta(days=1)
    return at.astimezone(timezone.utc)


def _when(earliest: datetime, now: datetime, release_id: str, window=None) -> datetime:
    """The first window at or after `earliest`; one missed by more than
    MISSED_AFTER (the machine was off) gives way to the latest window
    within MISSED_AFTER, else the next one: never in the middle of the day."""
    at = next_window(earliest, release_id, window)
    if at < now - MISSED_AFTER:
        at = next_window(now - MISSED_AFTER, release_id, window)
    return at


def _held(entry: dict, sent: dict, now: float) -> bool:
    if entry["release_id"] not in (sent.get("hold") or []):
        return False
    return now < protocol.iso_time(entry["published_at"]) + protocol.UPDATE_HOLD_MAX_DAYS * DAY


def eol_date(entry: dict, postponed: Optional[dict]) -> datetime:
    """When the end of support forces an update of the installed release."""
    forced = protocol.iso_time(entry["supported_until"]) + protocol.EOL_GRACE_DAYS * DAY
    if postponed is not None:
        forced = max(forced, postponed["until"])
    return datetime.fromtimestamp(forced, timezone.utc)


def plan(index: Optional[dict], data: Optional[dict] = None, now: Optional[float] = None,
         window=None, sent: Optional[dict] = None) -> Optional[dict]:
    """{release_id, version, sha256, reason, at (ISO)} or None."""
    src = updates.source()
    if index is None or src is None:
        return None
    forced = updates.forced(src)
    if not forced and src.get("check") != "security_auto":
        return None
    now = time.time() if now is None else now
    if protocol.index_expired(index, now):
        return None
    data = _load() if data is None else data
    # a standalone follows no manager (an old rollout.json is ignored)
    sent = {} if not forced else rollout() if sent is None else sent
    mine_id = build_info().get("release_id") or ""
    mine = updates._vkey(MADMIN_VERSION)
    allowed = ("stable", "candidate") if updates.channel() == "candidate" else ("stable",)

    def usable(e: dict) -> bool:
        tried = data["attempts"].get(e["release_id"])
        gone = data["unavailable"].get(e["release_id"], 0)
        return (not e["withdrawn"] and e["channel"] in allowed and updates._vkey(e["version"]) > mine
                and e["release_id"] != mine_id and not tried and now - gone > UNAVAILABLE_FOR
                and not _held(e, sent, now))

    newer = sorted((e for e in index["releases"] if usable(e)),
                   key=lambda e: (updates._vkey(e["version"]), e["published_at"]), reverse=True)
    if not newer:
        return None
    now_dt = datetime.fromtimestamp(now, timezone.utc)
    days = ring(sent)
    plans = []
    security = [e for e in newer if e["security"] != "none"]
    if security:
        e = security[0]
        earliest = datetime.fromtimestamp(protocol.iso_time(e["published_at"]), timezone.utc) + timedelta(days=days)
        plans.append((_when(earliest, now_dt, e["release_id"], window), 0, "security", e))
    current = protocol.index_entry(index, mine_id) if forced else None
    if current is not None:
        due = eol_date(current, policy.eol_postponement(mine_id))
        if due <= now_dt + timedelta(days=1):
            e = newer[0]
            plans.append((_when(due + timedelta(days=days), now_dt, e["release_id"], window), 1, "eol", e))
    if not plans:
        return None
    at, _, reason, e = min(plans, key=lambda p: (p[0], p[1]))
    return {"release_id": e["release_id"], "version": e["version"], "sha256": e["file_sha256"],
            "reason": reason, "at": at.isoformat()}


# --- What the instance and the manager are shown ---

def eol_info(index: Optional[dict]) -> Optional[dict]:
    """{supported_until, forced_at, postponed, can_postpone} of the installed
    release; forced_at None on a standalone instance (never forced)."""
    if index is None:
        return None
    mine_id = build_info().get("release_id") or ""
    current = protocol.index_entry(index, mine_id)
    if current is None:
        return None
    forced = updates.forced()
    postponed = policy.eol_postponement(mine_id) if forced else None
    warn_from = protocol.iso_time(current["supported_until"]) - protocol.EOL_WARN_DAYS * DAY
    return {"supported_until": current["supported_until"],
            "forced_at": eol_date(current, postponed).isoformat() if forced else None, "postponed": postponed,
            "can_postpone": forced and postponed is None and time.time() >= warn_from}


def status() -> dict:
    """GET /api/manager/updates: what is planned, what happened, the ring."""
    data = _load()
    index = updates.cached()
    src = updates.source()
    forced = updates.forced(src)
    check = None if src is None or forced else src.get("check")
    return {"planned": data.get("planned"), "last": data.get("last"), "ring": ring({} if not forced else None),
            "held": (rollout().get("hold") or []) if forced else [], "eol": eol_info(index),
            "enabled": forced or check == "security_auto", "check": check}


BANNER_BEFORE = 36 * 3600


def _available(index: Optional[dict]) -> Optional[dict]:
    """The newest security release a standalone with check "notify" may install."""
    if index is None or protocol.index_expired(index):
        return None
    for e in updates.summary(index)["newer"]:
        if e["security"] != "none":
            return {"version": e["version"], "security": e["security"]}
    return None


def banner() -> dict:
    """What every page shows: the automatic update planned within
    BANNER_BEFORE, the end of support from EOL_WARN_DAYS before it; on a
    standalone instance its custom repository (always: the customer must see
    where releases come from) and, with check "notify", a security release
    to install."""
    now = time.time()
    planned = _load().get("planned")
    if planned and protocol.iso_time(planned["at"]) - now > BANNER_BEFORE:
        planned = None
    index = updates.cached()
    eol = eol_info(index)
    if eol and protocol.iso_time(eol["supported_until"]) - protocol.EOL_WARN_DAYS * DAY > now:
        eol = None
    src = updates.source()
    custom = src if src is not None and src["kind"] == "custom" else None
    return {"planned": {k: planned[k] for k in ("version", "reason", "at")} if planned and src else None,
            "eol": {"version": MADMIN_VERSION, **eol} if eol else None,
            "repository": {"url": custom["url"], "check": custom["check"]} if custom else None,
            "available": _available(index) if custom and custom["check"] == "notify" else None}


def report_state() -> dict:
    """report.state.autoupdate."""
    data = _load()
    planned, last = data.get("planned"), data.get("last")
    return {"planned": {k: planned[k] for k in ("release_id", "reason", "at")} if planned else None,
            "last": {k: last.get(k) for k in ("release_id", "reason", "at", "result")} if last else None}


def postpone(by: str) -> dict:
    """The customer's one postponement of the forced end-of-support update,
    by EOL_POSTPONE_DAYS. ValueError when not possible."""
    index = updates.cached()
    mine_id = build_info().get("release_id") or ""
    current = protocol.index_entry(index, mine_id) if index else None
    if current is None:
        raise ValueError("la release installata non è nell'indice delle release")
    if not updates.forced():
        raise ValueError("su un'istanza indipendente l'aggiornamento di fine supporto non è mai automatico")
    info = eol_info(index)
    if info["postponed"] is not None:
        raise ValueError("l'aggiornamento di fine supporto è già stato rinviato una volta")
    if not info["can_postpone"]:
        raise ValueError("la fine del supporto non è ancora vicina")
    base = max(time.time(), eol_date(current, None).timestamp())
    return policy.postpone_eol(mine_id, int(base + protocol.EOL_POSTPONE_DAYS * DAY), by)


# --- Execution ---

async def _follow(data: dict) -> bool:
    """The outcome of the last automatic update, from the updater's journal."""
    from .update import update_state
    last = data.get("last")
    if not isinstance(last, dict) or last.get("result") != "started":
        return False
    journal = await update_state() or {}
    if journal.get("release_id") != last.get("release_id"):
        return False
    if journal.get("result") in ("ok", "rolled_back", "failed"):
        last["result"] = journal["result"]
        data["attempts"][last["release_id"]] = {"at": last["at"], "result": journal["result"]}
        return True
    return False


_tick_lock = asyncio.Lock()


async def tick(now: Optional[float] = None) -> Optional[dict]:
    """Plan, and install what is due. Returns the plan."""
    async with _tick_lock:
        return await _tick(now)


async def _tick(now: Optional[float]) -> Optional[dict]:
    from .commands import CommandError
    from .update import DownloadError, install
    data = _load()
    changed = await _follow(data)
    index = await asyncio.to_thread(updates.cached)
    planned = plan(index, data, now)
    if planned != data.get("planned"):
        data["planned"] = planned
        changed = True
    now = time.time() if now is None else now
    if index is not None:
        listed = {e["release_id"] for e in index["releases"]}
        for key in ("attempts", "unavailable"):
            for rid in [r for r in data[key] if r not in listed]:
                del data[key][rid]
                changed = True
    if planned is not None and protocol.iso_time(planned["at"]) <= now:
        rid = planned["release_id"]
        logger.info("automatic update (%s) to %s", planned["reason"], rid)
        previous = (data.get("last"), data["attempts"].get(rid))
        # Saved first: the updater restarts MADMIN as soon as it starts
        data["last"] = {"release_id": rid, "reason": planned["reason"], "at": int(now), "result": "started"}
        data["attempts"][rid] = {"at": int(now), "result": "started"}
        data["planned"] = None
        _save(data)
        try:
            await install(rid, planned["sha256"], uuid.uuid4().hex[:12], src=updates.source())
        except DownloadError as e:
            data["last"], _ = previous
            data["attempts"].pop(rid, None)
            if e.status == 404:
                logger.warning("automatic update: %s not in the repository, skipped for now", rid)
                data["unavailable"][rid] = int(now)
            else:
                logger.warning("automatic update to %s not started: %s", rid, e)
        except CommandError as e:
            if e.code == protocol.ERR_BUSY:
                logger.info("automatic update to %s waits: %s", rid, e)
                data["last"], _ = previous
                data["attempts"].pop(rid, None)
            else:
                logger.warning("automatic update to %s refused: %s", rid, e)
                data["last"].update(result="failed", detail=str(e)[:300])
                data["attempts"][rid]["result"] = "failed"
        data["planned"] = plan(index, data, now)
        changed = True
    if changed:
        _save(data)
    return data.get("planned")


async def run() -> None:
    """Background task: a tick every TICK seconds."""
    await asyncio.sleep(120)
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("automatic updates: tick failed")
        await asyncio.sleep(TICK)
