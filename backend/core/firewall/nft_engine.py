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
- release_iptables(): an instance upgraded from the iptables engine has
  MADMIN's iptables chains, jumps and ipsets removed once, so that they never
  filter the same packets (netfilter: every table at a hook must accept).
"""
import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
from typing import Dict, List, Optional, Set, Tuple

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
# iptables chains MADMIN owned up to 2.10: these and every chain reached from them
_OWNED_ROOTS = re.compile(r'^(MADMIN_|MOD_|MFWD_)')
_BUILTIN = {"INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"}

_loop: Optional[asyncio.AbstractEventLoop] = None
_event: Optional[asyncio.Event] = None
_worker: Optional[asyncio.Task] = None
_last_digest: Optional[str] = None
# The IR last loaded: what a change is compared with to decide whether it
# needs a confirmation
_last_ruleset: Optional[dict] = None
_iptables_released = False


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
        await orchestrator.snapshot_counters(session)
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
    await _release_once()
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


# --- Upgrade from the iptables engine ---------------------------------------------------------

async def _release_once() -> None:
    global _iptables_released
    if _iptables_released or get_settings().mock_iptables:
        return
    try:
        removed = await asyncio.to_thread(release_iptables)
        _iptables_released = True
        if removed:
            logger.info(f"iptables released to nftables: {removed} MADMIN chains removed")
    except Exception as e:
        logger.error(f"iptables not released (MADMIN chains may still filter): {e}", exc_info=True)


def owned_chains(save: str) -> Tuple[Set[str], Dict[str, str], Dict[str, List[str]]]:
    """From `iptables-save -t <table>`: (chains MADMIN owns, {chain: policy}
    of the built-in ones, {chain: rule lines}). Owned: MADMIN_*, MOD_*, MFWD_*
    and every user chain they jump or go to."""
    policies: Dict[str, str] = {}
    chains: Set[str] = set()
    rules: Dict[str, List[str]] = {}
    for line in save.splitlines():
        if line.startswith(":"):
            name, policy = line[1:].split()[:2]
            chains.add(name)
            if policy != "-":
                policies[name] = policy
        elif line.startswith("-A "):
            parts = line.split()
            rules.setdefault(parts[1], []).append(line)

    def targets(chain: str) -> Set[str]:
        out = set()
        for line in rules.get(chain, []):
            parts = line.split()
            for flag in ("-j", "-g"):
                if flag in parts:
                    i = parts.index(flag)
                    if i + 1 < len(parts) and parts[i + 1] in chains:
                        out.add(parts[i + 1])
        return out

    owned = {c for c in chains if _OWNED_ROOTS.match(c) and c not in _BUILTIN}
    todo = list(owned)
    while todo:
        for t in targets(todo.pop()):
            if t not in owned and t not in _BUILTIN:
                owned.add(t)
                todo.append(t)
    return owned, policies, rules


def release_payload(table: str, save: str) -> Optional[str]:
    """iptables-restore --noflush input that removes MADMIN's chains and the
    jumps to them from `table`, keeping every other rule, and opens the
    filter policies the iptables boot guard closed. None: nothing to do."""
    owned, policies, rules = owned_chains(save)
    open_policy = table == "filter" and any(policies.get(c) == "DROP" for c in ("INPUT", "FORWARD"))
    if not owned and not open_policy:
        return None

    def jumps_to_owned(line: str) -> bool:
        parts = line.split()
        return any(f in parts and parts.index(f) + 1 < len(parts) and parts[parts.index(f) + 1] in owned
                   for f in ("-j", "-g"))

    out = [f"*{table}"]
    rebuilt = []
    for chain, policy in policies.items():
        if table == "filter" and chain in ("INPUT", "FORWARD"):
            policy = "ACCEPT"
        out.append(f":{chain} {policy} [0:0]")
        if any(jumps_to_owned(l) for l in rules.get(chain, [])):
            rebuilt.append(chain)
    for chain in rebuilt:
        out.append(f"-F {chain}")
        out += [l for l in rules.get(chain, []) if not jumps_to_owned(l)]
    for chain in sorted(owned):
        out.append(f"-F {chain}")
    for chain in sorted(owned):
        out.append(f"-X {chain}")
    out.append("COMMIT")
    return "\n".join(out) + "\n"


def release_iptables() -> int:
    """Remove MADMIN from iptables and ipset, and persist what is left (so
    that netfilter-persistent does not load MADMIN's chains at boot).
    Blocking. Returns the chains removed."""
    removed = 0
    for table in ("raw", "mangle", "nat", "filter"):
        try:
            r = subprocess.run(["iptables-save", "-t", table], capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            return 0  # no iptables at all: nothing of MADMIN's there
        if r.returncode != 0:
            continue
        payload = release_payload(table, r.stdout)
        if payload is None:
            continue
        subprocess.run(["iptables-restore", "-w", "--noflush"], input=payload, capture_output=True,
                       text=True, check=True, timeout=60)
        removed += payload.count("\n-X ")
    try:
        names = subprocess.run(["ipset", "list", "-name"], capture_output=True, text=True, timeout=30)
        sets = [n for n in names.stdout.split() if n.startswith("MADMIN_")] if names.returncode == 0 else []
        # list:set sets first, so that no member is still referenced
        for name in sorted(sets, key=lambda n: 0 if n.startswith(("MADMIN_AG_", "MADMIN_RS_", "MADMIN_RD_")) else 1):
            subprocess.run(["ipset", "destroy", name], capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        pass
    _persist_iptables()
    return removed


def _persist_iptables() -> None:
    """What is left in iptables (rules of others) written where
    netfilter-persistent, when still installed, loads it at boot; the old
    ipset dump goes (its MADMIN_ sets are gone)."""
    if not os.path.isdir("/etc/iptables"):
        return
    from core.fsutil import atomic_write
    r = subprocess.run(["iptables-save"], capture_output=True, text=True, timeout=30)
    if r.returncode == 0:
        atomic_write("/etc/iptables/rules.v4", r.stdout, mode=0o640)
    try:
        os.unlink("/etc/iptables/ipsets.conf")
    except FileNotFoundError:
        pass
