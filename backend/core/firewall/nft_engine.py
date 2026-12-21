"""
The firewall engine (MADMIN 2 phase 2; the only one from 2.11.0).

The whole ruleset, modules included, is built from the database as typed IR
(core/firewall/ir.py) and loaded by madmind as table `inet madmin` in one
transaction (`firewall_apply`). madmind keeps it as the boot copy, puts it
back when something else changes it, and answers the counters.

- apply(): from apply_rules (core rules, objects, pools, sections).
- request_reconcile(): after a commit that changed module data or module
  chains (listener in core.firewall.triggers) and after module activation.
  A worker builds the IR again a moment later and loads it when it changed;
  it also does so every RECONCILE_PERIOD, for state that is not in the
  database (interface addresses, a service stopped).
"""
import asyncio
import hashlib
import json
import logging
import re
from typing import Dict, Optional, Tuple

from config import get_settings
from core.concurrency import resource_lock

logger = logging.getLogger(__name__)

DEBOUNCE = 1.0
RECONCILE_PERIOD = 60.0

# Comments that carry a rule id
_COUNTER_COMMENT_RE = re.compile(
    r'^(?:ID_|MADMIN_AUTO_[A-Z]+_|MADMIN_NATMARK_)'
    r'([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$'
)

_loop: Optional[asyncio.AbstractEventLoop] = None
_event: Optional[asyncio.Event] = None
_worker: Optional[asyncio.Task] = None
_last_digest: Optional[str] = None
# The IR last loaded: what a change is compared with to decide whether it
# needs a confirmation
_last_ruleset: Optional[dict] = None


def digest(ruleset: dict) -> str:
    return hashlib.sha256(json.dumps(ruleset, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --- Apply --------------------------------------------------------------------

async def apply(session, orchestrator, confirm: bool = False) -> dict:
    """Build the IR and have madmind load it. Raises FirewallError (the error
    every apply_rules caller handles) when madmind refuses it or is not
    there: the previous ruleset stays loaded. Caller holds firewall:apply.

    confirm: loaded pending (madmind rolls it back unless confirmed) when the
    part that decides how the machine is reached changed (commit.needs_confirm)."""
    global _last_digest, _last_ruleset
    from core.madmind import MadmindError, get_client
    from config import get_settings
    from . import commit, ir
    from .naming import FirewallError

    # madmind went back to the confirmed ruleset and the database does not
    # know yet: loading the database now would make the unconfirmed change
    # the confirmed one. commit.settle() restores the database first.
    await commit.guard()

    ruleset = await ir.build_ir(session, orchestrator)
    new_digest = digest(ruleset)
    # Counters accumulated so far are kept before the table is replaced
    try:
        await orchestrator.snapshot_counters(session, wait=True)
    except Exception as e:
        logger.warning(f"snapshot_counters failed before apply (non-fatal): {e}")
    pending = confirm and commit.needs_confirm(_last_ruleset, ruleset)
    try:
        if pending:
            params = {"ruleset": ruleset, "confirm_timeout": get_settings().firewall_confirm_timeout}
            reply = await get_client().call("firewall_apply_pending", params, timeout=120.0)
        else:
            reply = await get_client().call("firewall_apply", ruleset, timeout=120.0)
    except MadmindError as e:
        logger.error(f"nftables ruleset not loaded: {e}")
        raise FirewallError(f"nftables: {e.message}")
    _last_digest = new_digest
    _last_ruleset = ruleset
    if reply.get("changed"):
        await orchestrator.rebaseline_counters(session)
        logger.info(
            f"nftables ruleset loaded: {reply.get('chains')} chains, {reply.get('rules')} rules,"
            f" {reply.get('sets')} sets" + (" (to be confirmed)" if reply.get("pending_until") else "")
        )
    return reply


async def reconcile() -> bool:
    """Build the IR again and load it when it changed. True when loaded."""
    from core.database import async_session_maker
    from . import ir
    from .orchestrator import firewall_orchestrator

    async with resource_lock("firewall:apply"):
        async with async_session_maker() as session:
            ruleset = await ir.build_ir(session, firewall_orchestrator)
            if digest(ruleset) == _last_digest:
                return False
            await apply(session, firewall_orchestrator)
            await session.commit()
            return True


# --- Reconcile worker ---------------------------------------------------------

def start() -> None:
    """At startup, after the first apply: the worker that answers
    request_reconcile and rebuilds every RECONCILE_PERIOD."""
    global _loop, _event, _worker
    if _worker is not None:
        return
    from . import triggers
    triggers.install()
    _loop = asyncio.get_running_loop()
    _event = asyncio.Event()
    _worker = asyncio.create_task(_run(), name="firewall-nft-reconcile")


async def stop() -> None:
    global _worker
    if _worker is not None:
        _worker.cancel()
        try:
            await _worker
        except (asyncio.CancelledError, Exception):
            pass
        _worker = None


def request_reconcile() -> None:
    """Ask for the ruleset to be built and loaded again (debounced). Safe from
    any thread; does nothing before start()."""
    loop, event = _loop, _event
    if loop is None or event is None:
        return
    try:
        loop.call_soon_threadsafe(event.set)
    except RuntimeError:
        pass  # loop closed (shutdown)


async def _run() -> None:
    assert _event is not None
    while True:
        try:
            await asyncio.wait_for(_event.wait(), RECONCILE_PERIOD)
            await asyncio.sleep(DEBOUNCE)
        except asyncio.TimeoutError:
            pass
        _event.clear()
        try:
            if await reconcile():
                logger.info("nftables ruleset rebuilt (module or state change)")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"nftables reconcile failed: {e}", exc_info=True)


# --- Counters -----------------------------------------------------------------

async def read_counters() -> Dict[str, Tuple[int, int]]:
    """{rule id: (packets, bytes)} summed over the rule and its companions.
    {} when madmind does not answer."""
    from core.madmind import MadmindError, get_client
    try:
        reply = await get_client().call("firewall_counters", timeout=30.0)
    except MadmindError as e:
        logger.warning(f"Could not read rule counters: {e}")
        return {}
    totals: Dict[str, Tuple[int, int]] = {}
    for r in reply.get("rules") or []:
        m = _COUNTER_COMMENT_RE.match(str(r.get("comment", "")))
        if not m:
            continue
        p, b = totals.get(m.group(1), (0, 0))
        totals[m.group(1)] = (p + int(r.get("packets", 0)), b + int(r.get("bytes", 0)))
    return totals
