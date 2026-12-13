"""
What this instance's administrators allow the manager to do: what it sees
(the link mode) and support access.

DATA_DIR/manager/policy.json (0600, like the identity; not in configuration
backups, so an archive restored elsewhere carries no consent):

    consent   {ui, ssh, until, by, request_id?, reason?}: support access allowed
              until `until` (unix time, at most SUPPORT_CONSENT_HOURS_MAX ahead),
              and why (sent to the manager: its operators need not say it again)
    standing  {ui, ssh, by, at}: allowed until changed ("sempre consentita")
    rejected  [{id, at}]: support requests refused (the last few)
    mode      {mode, by, at}: protocol.MODE_MANAGED (default) or MODE_PRESENCE
              (the manager sees only name, version and address, and installs
              licenses)
    eol_postponed {<release id>: {until, by, at}}: the one postponement of the
              forced end-of-support update of that release (autoupdate.py)

Only the local API (router.py, superuser + password and 2FA) writes it. The
manager learns it from report.state.support and cannot change it: the
support commands check it here (support.py).
"""
import json
import logging
import threading
import time
from typing import Optional

from . import identity as ident, protocol

logger = logging.getLogger(__name__)

FILE = "policy.json"
_lock = threading.Lock()


def _load() -> dict:
    raw = ident.read_file(FILE)
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        logger.warning("Manager: %s unreadable, treated as empty", FILE)
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    ident.write_private(FILE, json.dumps(data, sort_keys=True).encode())


def _flags(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    return {kind: raw.get(kind) is True for kind in protocol.SUPPORT_KINDS}


def consent(now: Optional[float] = None) -> Optional[dict]:
    """The consent in force, or None (none given, expired, or allowing nothing)."""
    c = _load().get("consent")
    if not isinstance(c, dict):
        return None
    until = c.get("until")
    now = time.time() if now is None else now
    if not isinstance(until, (int, float)) or isinstance(until, bool) or until <= now:
        return None
    flags = _flags(c)
    if not any(flags.values()):
        return None
    reason = c.get("reason")
    return {**flags, "until": int(until), "by": str(c.get("by", ""))[:100],
            "request_id": c.get("request_id") if isinstance(c.get("request_id"), str) else None,
            "reason": reason[:protocol.SUPPORT_REASON_MAX] if isinstance(reason, str) else ""}


def mode() -> str:
    m = _load().get("mode")
    value = m.get("mode") if isinstance(m, dict) else None
    return value if value in protocol.LINK_MODES else protocol.MODE_MANAGED


def set_mode(value: str, by: str) -> str:
    if value not in protocol.LINK_MODES:
        raise ValueError("modalità non prevista")
    with _lock:
        data = _load()
        data["mode"] = {"mode": value, "by": by[:100], "at": int(time.time())}
        if value == protocol.MODE_PRESENCE:
            # No support in presence: a consent given before does not survive
            data.pop("consent", None)
        _save(data)
    return value


def standing() -> dict:
    s = _load().get("standing")
    return {**_flags(s), "by": str((s or {}).get("by", ""))[:100] if isinstance(s, dict) else ""}


def rejected() -> list:
    rows = _load().get("rejected")
    return [r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)] \
        if isinstance(rows, list) else []


def state(now: Optional[float] = None) -> dict:
    """The part of report.state.support this file gives."""
    c = consent(now)
    s = standing()
    return {
        "consent": ({"ui": c["ui"], "ssh": c["ssh"], "until": c["until"],
                     **({"request_id": c["request_id"]} if c["request_id"] else {}),
                     **({"reason": c["reason"]} if c["reason"] else {})} if c else None),
        "standing": {kind: s[kind] for kind in protocol.SUPPORT_KINDS},
        "rejected": rejected(),
    }


def allowance(kind: str, now: Optional[float] = None) -> Optional[float]:
    """protocol.support_allowance over this instance's own policy (nothing in presence)."""
    if mode() == protocol.MODE_PRESENCE:
        return None
    return protocol.support_allowance(state(now), kind, now)


def give_consent(ui: bool, ssh: bool, hours: int, by: str, request_id: Optional[str] = None,
                 now: Optional[float] = None, reason: str = "") -> dict:
    if not (ui or ssh):
        raise ValueError("consenso vuoto: scegliere UI, SSH o entrambi")
    if not 1 <= hours <= protocol.SUPPORT_CONSENT_HOURS_MAX:
        raise ValueError(f"durata da 1 a {protocol.SUPPORT_CONSENT_HOURS_MAX} ore")
    now = time.time() if now is None else now
    with _lock:
        data = _load()
        data["consent"] = {"ui": bool(ui), "ssh": bool(ssh), "until": int(now + hours * 3600),
                           "by": by[:100], "at": int(now),
                           **({"request_id": request_id[:64]} if request_id else {}),
                           **({"reason": reason.strip()[:protocol.SUPPORT_REASON_MAX]} if reason.strip() else {})}
        _save(data)
    return consent(now)


def withdraw_consent() -> Optional[dict]:
    """Ends the consent now; returns the one that was in force."""
    with _lock:
        data = _load()
        previous = data.pop("consent", None)
        _save(data)
    return previous if isinstance(previous, dict) else None


def set_standing(ui: bool, ssh: bool, by: str) -> dict:
    with _lock:
        data = _load()
        data["standing"] = {"ui": bool(ui), "ssh": bool(ssh), "by": by[:100], "at": int(time.time())}
        _save(data)
    return standing()


def reject(request_id: str) -> None:
    with _lock:
        data = _load()
        rows = [r for r in (data.get("rejected") or []) if isinstance(r, dict) and r.get("id") != request_id]
        rows.append({"id": request_id[:64], "at": int(time.time())})
        data["rejected"] = rows[-protocol.SUPPORT_REJECTED_KEEP:]
        _save(data)


def expire(now: Optional[float] = None) -> bool:
    """Drops a consent past its end; True when one was dropped."""
    now = time.time() if now is None else now
    with _lock:
        data = _load()
        c = data.get("consent")
        if not isinstance(c, dict):
            return False
        until = c.get("until")
        if isinstance(until, (int, float)) and not isinstance(until, bool) and until > now:
            return False
        data.pop("consent", None)
        _save(data)
    return True


def eol_postponement(release_id: str) -> Optional[dict]:
    """{until, by, at} when the end-of-support update of release_id was postponed."""
    p = (_load().get("eol_postponed") or {}).get(release_id)
    if isinstance(p, dict) and isinstance(p.get("until"), int) and not isinstance(p.get("until"), bool):
        return p
    return None


def postpone_eol(release_id: str, until: int, by: str) -> dict:
    """Once per release: raises ValueError when it was already postponed.
    Only the postponement of the installed release is kept."""
    with _lock:
        data = _load()
        rows = data.get("eol_postponed")
        rows = rows if isinstance(rows, dict) else {}
        if release_id in rows:
            raise ValueError("l'aggiornamento di fine supporto è già stato rinviato una volta")
        entry = {"until": int(until), "by": by[:100], "at": int(time.time())}
        data["eol_postponed"] = {release_id: entry}
        _save(data)
    return entry
