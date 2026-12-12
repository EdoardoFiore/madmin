"""
Commit-confirm for the firewall (MADMIN 2 phase 2).

A change made by a person that touches how the machine is reached (the
input, gateway and prerouting chains, or any address set) is loaded by
madmind as *pending*: the boot copy stays the last confirmed ruleset, and
madmind loads it again by itself unless the change is confirmed within
FIREWALL_CONFIRM_TIMEOUT seconds (or when madmind restarts first). A change
that cuts the panel off therefore undoes itself, even with nobody, and no
backend, able to reach the machine.

The database follows madmind, never the other way round:
- confirmed: the pending configuration versions become confirmed;
- rolled back (timeout, request, restart): the firewall configuration of the
  last confirmed version is written back to the database, the pending ones
  are marked rolled_back and a "rollback" version records the return.

A confirmation is refused (ConfirmRefused) when the client asking for it
could not open the panel again: its request travels on a connection the
ESTABLISHED rule keeps accepting, so arriving proves nothing (2.30.1).

Until the database knows, no ruleset built from it may be loaded (guard()):
it would make the unconfirmed change the confirmed one. A watcher settles
the database within seconds; at startup recover() does so before the first
apply.
"""
import asyncio
import ipaddress
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from core.concurrency import resource_lock
from .editlock import lock_edits

logger = logging.getLogger(__name__)

# What decides whether the machine can be reached: traffic to the machine
# itself, the LAN isolation in front of it, and destination NAT (a port
# forward can take the panel's port). Sets are compared whole: an object in
# an allow rule decides who gets in.
MANAGEMENT_CHAINS = ("input", "gw_excepts", "gw_protect", "prerouting")

ACTIVE_PERIOD = 2.0
IDLE_PERIOD = 30.0

# madmind holds a ruleset this process loaded pending, as far as it knows
_awaiting = False
_wake: Optional[asyncio.Event] = None
_worker: Optional[asyncio.Task] = None


def _only_logs(rule: dict) -> bool:
    from core.traffic.service import MARK_MASK
    action = rule.get("action") or {}
    return action.get("type") == "log" or (
        action.get("type") == "set_ct_mark" and action.get("mask") == MARK_MASK)


def management_view(ruleset: Optional[dict]) -> str:
    if ruleset is None:
        return ""
    # a log rule or a traffic-log mark never decides a packet: turning
    # logging on or off needs no confirmation
    chains = {
        c.get("name"): {**c, "rules": [r for r in c.get("rules") or [] if not _only_logs(r)]}
        for c in ruleset.get("chains") or [] if c.get("name") in MANAGEMENT_CHAINS
    }
    view = {"chains": chains, "sets": ruleset.get("sets") or []}
    return json.dumps(view, sort_keys=True, separators=(",", ":"))


def needs_confirm(before: Optional[dict], after: dict) -> bool:
    """Whether loading `after` over `before` can change how the machine is
    reached. Unknown before (first load of this process): yes."""
    return before is None or management_view(before) != management_view(after)


def wants_confirm(version_kind: str) -> bool:
    """A change by a person: version kind apply or rollback, made in a
    request of a user (not the system, not a manager command, where nobody
    is there to confirm)."""
    from core.versions.service import current_actor
    actor = current_actor.get()
    return version_kind in ("apply", "rollback") and bool(actor) and not actor.startswith("manager:")


def deadline(reply: Optional[dict]) -> Optional[datetime]:
    until = (reply or {}).get("pending_until")
    return datetime.fromtimestamp(int(until), tz=timezone.utc) if until else None


async def madmind_status() -> dict:
    from core.madmind import get_client
    return await get_client().call("firewall_status", timeout=30.0)


# --- Apply side ---------------------------------------------------------------

async def pending_started(until: datetime) -> None:
    """After a pending load (caller holds firewall:apply)."""
    global _awaiting
    from core.versions import service as versions
    _awaiting = True
    from core.events import service as events
    events.user("firewall.pending", f"firewall change loaded on trial until {until:%H:%M:%S} UTC",
                level="warning", data={"until": until.isoformat()})
    try:
        await versions.set_pending_deadline(until)
    except Exception as e:
        logger.error(f"Pending deadline not recorded: {e}")
    _poke()


async def guard() -> None:
    """Before a load (caller holds firewall:apply): refuse while madmind has
    rolled back and the database is not settled yet."""
    from core.madmind import MadmindError
    from .naming import FirewallError
    if not _awaiting:
        return
    try:
        status = await madmind_status()
    except MadmindError as e:
        raise FirewallError(f"nftables: {e.message}")
    if status.get("pending_until"):
        return
    _poke()
    raise FirewallError(
        "Il firewall è appena tornato all'ultima configurazione confermata: "
        "attendi qualche secondo e ripeti la modifica."
    )


# --- Settle -------------------------------------------------------------------

@asynccontextmanager
async def _editing():
    """A session that may rewrite the rules, with the locks in the order every
    change takes them (editlock.py)."""
    from core.database import async_session_maker
    async with async_session_maker() as session:
        await lock_edits(session)
        async with resource_lock("firewall:apply"):
            yield session


async def settle() -> Optional[str]:
    """Bring the database in line with madmind: pending, confirmed,
    rolled_back, or None when there was nothing to settle."""
    async with _editing() as session:
        return await _settle_locked(session)


async def _settle_locked(session) -> Optional[str]:
    global _awaiting
    from core.madmind import MadmindError
    from core.versions import service as versions
    if not _awaiting and not await versions.pending_versions(session):
        return None
    try:
        status = await madmind_status()
    except MadmindError as e:
        logger.warning(f"Commit state not read from madmind: {e}")
        return None
    if status.get("pending_until"):
        _awaiting = True
        return "pending"
    _awaiting = False
    last = status.get("last_commit") or {}
    if last.get("outcome") == "confirmed":
        await versions.resolve_pending("confirmed")
        return "confirmed"
    # Rolled back (timeout, request, restart), or madmind does not know:
    # it loads the boot copy, the confirmed ruleset, either way
    await _restore_confirmed(session, last.get("reason") or "restart")
    return "rolled_back"


async def _restore_confirmed(session, reason: str) -> None:
    from core.versions import service as versions
    from .orchestrator import firewall_orchestrator
    base = await versions.last_confirmed(session)
    if base is not None:
        warnings = await versions.restore_state(session, base.state)
        for w in warnings:
            logger.warning(f"Rollback: {w}")
    await firewall_orchestrator._apply_rules(session, confirm=False)
    why = {"timeout": "non confermata in tempo", "request": "annullata", "restart": "riavvio prima della conferma"}
    await versions.record_quietly(
        session, "rollback",
        message=f"Modifica {why.get(reason, reason)}: ritorno alla versione {base.number if base else '-'}",
    )
    await session.commit()
    await versions.resolve_pending("rolled_back")
    logger.warning(f"Firewall change rolled back ({reason}), database restored to version "
                   f"{base.number if base else '-'}")
    from core.events import service as events
    events.emit("user" if reason == "request" else "system", "firewall.rolled_back",
                f"firewall change rolled back ({reason}), back to version {base.number if base else '-'}",
                level="warning", data={"reason": reason, "version": base.number if base else None})


async def recover(session) -> Optional[str]:
    """At startup, before the first apply (no lock needed yet)."""
    return await _settle_locked(session)


# --- Requests -----------------------------------------------------------------

class ConfirmRefused(Exception):
    """The client asking would lose the panel, or might: `uncertain`."""

    def __init__(self, message: str, uncertain: bool):
        super().__init__(message)
        self.uncertain = uncertain


def panel_verdict(sessions: list, port: int) -> str:
    """allowed | denied | uncertain: whether the client these sessions belong
    to could connect to the panel again, from madmind's verdict on each of
    its connections to the panel's port. One address of the machine that
    still answers is enough. The port is read on the reply side, where a
    port forward has already been undone."""
    found = {((s.get("verdict") or {}).get("decision") or "uncertain") for s in sessions
             if s.get("proto") == 6 and (s.get("reply") or {}).get("sport") == port}
    if "allowed" in found:
        return "allowed"
    if found == {"denied"}:
        return "denied"
    return "uncertain"


async def _check_client(client_ip: str) -> None:
    """Raise ConfirmRefused unless `client_ip` can open a new connection to
    the panel under the loaded (pending) ruleset."""
    from core.madmind import MadmindError, get_client
    from core.settings.service import network_service
    try:
        ip = ipaddress.IPv4Address(client_ip)
    except ValueError:
        return   # IPv6 never opens a new connection here (blocked before any rule)
    if ip.is_loopback:
        return   # always accepted by the built-in rule (manager tunnel, local tools)
    try:
        reply = await get_client().call("sessions_list", {"src": str(ip), "verdicts": True, "limit": 10000},
                                        timeout=30.0)
        verdict = panel_verdict(reply.get("sessions") or [], await network_service._get_current_port())
    except (MadmindError, OSError) as e:
        logger.warning(f"Commit: access of {ip} to the panel not checked: {e}")
        verdict = "uncertain"
    if verdict == "denied":
        raise ConfirmRefused(
            f"Con questa modifica {ip} non può più aprire il pannello: funziona ancora solo perché la "
            "connessione era già aperta. Confermando rischi di perdere l'accesso.", uncertain=False)
    if verdict == "uncertain":
        raise ConfirmRefused(
            f"Non è possibile stabilire se {ip} potrà ancora aprire il pannello con questa modifica. "
            "Prima di confermare prova ad aprirlo da una finestra in incognito.", uncertain=True)


async def confirm(client_ip: Optional[str] = None, force: bool = False) -> dict:
    """Keep the pending change. With `client_ip`, only if that client could
    still connect to the panel (ConfirmRefused otherwise), unless `force`."""
    global _awaiting
    from core.madmind import MadmindError, get_client
    from core.versions import service as versions
    from .naming import FirewallError
    async with _editing() as session:
        try:
            if client_ip and not force and (await madmind_status()).get("pending_until"):
                await _check_client(client_ip)
            reply = await get_client().call("firewall_confirm", timeout=60.0)
        except MadmindError as e:
            raise FirewallError(f"nftables: {e.message}")
        if reply.get("confirmed"):
            _awaiting = False
            count = await versions.resolve_pending("confirmed")
            from core.events import service as events
            events.user("firewall.confirmed", f"firewall change confirmed ({count} version(s))",
                        data={"versions": count, "forced": force})
            return {"outcome": "confirmed", "versions": count}
        # Nothing pending in madmind any more: settle with what happened
        return {"outcome": await _settle_locked(session)}


async def rollback() -> dict:
    from core.madmind import MadmindError, get_client
    from .naming import FirewallError
    async with _editing() as session:
        try:
            await get_client().call("firewall_rollback", timeout=120.0)
        except MadmindError as e:
            raise FirewallError(f"nftables: {e.message}")
        return {"outcome": await _settle_locked(session)}


async def state(session) -> dict:
    """For the panel's banner."""
    from config import get_settings
    from core.madmind import MadmindError
    from core.versions import service as versions
    try:
        status = await madmind_status()
    except MadmindError as e:
        status = {"error": e.message}
    pending = await versions.pending_versions(session)
    until = status.get("pending_until")
    now = datetime.now(timezone.utc)
    return {
        "pending": bool(until) or bool(pending),
        "pending_until": until,
        "remaining": max(0, int(until - now.timestamp())) if until else None,
        "timeout": get_settings().firewall_confirm_timeout,
        "versions": [
            {"number": v.number, "author": v.author, "created_at": v.created_at, "summary": v.summary}
            for v in pending
        ],
        "last_commit": status.get("last_commit"),
        "error": status.get("error"),
    }


# --- Watcher ------------------------------------------------------------------

def _poke() -> None:
    if _wake is not None:
        _wake.set()


def start() -> None:
    global _wake, _worker
    if _worker is not None:
        return
    _wake = asyncio.Event()
    _worker = asyncio.create_task(_run(), name="firewall-commit-watch")


async def stop() -> None:
    global _worker
    if _worker is not None:
        _worker.cancel()
        try:
            await _worker
        except (asyncio.CancelledError, Exception):
            pass
        _worker = None


async def _run() -> None:
    assert _wake is not None
    while True:
        try:
            await asyncio.wait_for(_wake.wait(), ACTIVE_PERIOD if _awaiting else IDLE_PERIOD)
        except asyncio.TimeoutError:
            pass
        _wake.clear()
        try:
            outcome = await settle()
            if outcome in ("confirmed", "rolled_back"):
                logger.info(f"Firewall commit settled: {outcome}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Firewall commit watcher: {e}", exc_info=True)
