"""
Manager agent: how this instance talks to its manager (madmin-manager
docs/PROTOCOL.md).

Nothing listens on the instance and nothing stays open. One background task
(started from the lifespan) sends a report, POST <manager>/agent/report with
mutual TLS, every `next_in` seconds: the manager decides (60 s by default, 10 s
while something is going on for this instance), and the agent adds ±20 %
jitter so a fleet does not report in step. The answer carries the commands
queued for this instance; their results go in the following reports until
the manager acknowledges them. A finished command, or a change the manager
must know about (support access expired, an OS action done), sends the next
report early (wake(), at most every MIN_GAP seconds).

The session channel (session.py) is opened only when an answer asks for it,
for what must happen now (support access, tunnels), and the manager closes it
when it is no longer needed.

Refusals: 403 "revoked" means the manager revoked this instance: the agent
removes the support access the manager opened, stops and waits for a new
enrollment. 403 "suspended" keeps everything and reports again in 15 minutes;
429 waits Retry-After. Any other failure (network, another status, a body that
is not the protocol's JSON, a 403 from nginx) retries with a growing,
jittered delay up to backoff_max.

Commands are deduplicated by id and their results cached: a command the
manager sends again (it lost the answer) gets the cached result, never a
second execution. Results of commands that restart MADMIN are persisted
(results.json) and reported again after the restart.

Every report carries the state the manager must not lose track of (open
support access, installed licenses, running commands, trusted CAs, the
updater's journal, a kernel trial): there are no events, the manager
compares the state. Capabilities and facts travel only when their digest
changes, or when the manager asks for them (it restarted).

The manager tunes the agent through the answer's config (report and facts
intervals, longest backoff), each value clamped to protocol.CONFIG_LIMITS;
fields, wants and config keys this agent does not know are ignored.

In presence-only mode (policy.mode, the customer's choice) a report carries
the mode, the facts cut to protocol.PRESENCE_FACTS, the licenses, the
updater's and the kernel's state and the command results: no stats, history
or support. An answer's open_session and support_request are ignored there,
and commands.execute refuses what is not a presence command.

Without an enrollment (DATA_DIR/manager/state.json) the task only watches that
file, so `python -m core.manager enroll` takes effect without a restart. With a
registration waiting for approval (pending.json) it polls the manager every
minute until the request is approved, rejected or expired.
"""
import asyncio
import json
import logging
import random
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Callable, Optional
from urllib.parse import urlsplit

import httpx

from config import MADMIN_VERSION
from core.concurrency import spawn_background

from . import commands, identity as ident, policy, protocol
from .identity import ManagerIdentity, ManagerIdentityError
from .inventory import collect_facts, collect_stats, facts_digest
from .session import Session

logger = logging.getLogger("madmin.manager")

RENEW_CHECK_INTERVAL = 6 * 3600
STATE_POLL_INTERVAL = 30
# Two reports are at least this far apart; a wake waits this long for more
MIN_GAP = 3.0
WAKE_DEBOUNCE = 2.0
JITTER = 0.2
STATUS_REFRESH = 300
DETAIL_POINTS = 240
_RESULT_CACHE = 500
_UNACKED_MAX = 200
_PERSISTED_RESULTS = 50
_MAX_COMMANDS = 100
_TIMEOUT = httpx.Timeout(30.0, connect=15.0)

# Abilities of this agent that are not commands (report.features)
FEATURES: list = []


class _Revoked(Exception):
    pass


class _Wait(Exception):
    """The manager asked to come back later (suspended, busy)."""

    def __init__(self, seconds: float, why: str):
        super().__init__(why)
        self.seconds = seconds


class _Failed(Exception):
    pass


def _support_request(raw) -> Optional[dict]:
    """answer.support_request, checked: what the banner may show."""
    if not isinstance(raw, dict):
        return None
    rid = raw.get("id")
    exp = raw.get("expires_at")
    kinds = raw.get("kinds") if isinstance(raw.get("kinds"), list) else []
    kinds = [k for k in protocol.SUPPORT_KINDS if k in kinds]
    if not isinstance(rid, str) or not 1 <= len(rid) <= 64 or not kinds \
            or not isinstance(exp, int) or isinstance(exp, bool) or exp <= time.time():
        return None
    return {"id": rid, "operator": str(raw.get("operator", ""))[:100], "reason": str(raw.get("reason", ""))[:500],
            "kinds": kinds, "expires_at": exp}


def _refusal(r: httpx.Response) -> Optional[str]:
    """The protocol's refusal code of an answer, None when it is not one (a
    403 from nginx is HTML, never a revocation)."""
    try:
        body = r.json()
    except ValueError:
        return None
    code = body.get("code") if isinstance(body, dict) else None
    return code if isinstance(code, str) else None


class ManagerAgent:
    def __init__(self) -> None:
        self.identity: Optional[ManagerIdentity] = None
        self.connected = False
        self.session = Session(self)
        # Results by command id: the cache answers repeats, the unacknowledged
        # ones go in the reports
        self._results: "OrderedDict[str, dict]" = OrderedDict()
        self._unacked: "OrderedDict[str, dict]" = OrderedDict()
        self._progress: dict = {}
        self._running: set = set()
        self._state_mtime: tuple = ()
        self._last_renew_check = 0.0
        self._wake: Optional[asyncio.Event] = None
        self._last_report = 0.0
        self._client: Optional[httpx.AsyncClient] = None
        self._client_key: tuple = ()
        self._status: tuple = (None, None, 0.0)
        # What the manager holds: capabilities and facts are sent when it does not
        self._caps_sent = False
        self._facts: Optional[dict] = None
        self._facts_digest = ""
        self._facts_at = 0.0
        self._facts_due = True
        self._facts_sent = ""
        # Digest of what the mode shares of the facts: (facts_at, mode, digest)
        self._shared: tuple = (None, None, "")
        self.mode = protocol.MODE_MANAGED
        # Monotonic time of the last history sent; None: not yet (a machine up
        # for less than STATS_HISTORY_INTERVAL has a monotonic clock below it)
        self._history_at: Optional[float] = None
        # Asked for by the last answer, for the next report
        self._want: dict = {}
        # Set by the manager in the answers (kept across reports, reset by a restart)
        self.config = {key: default for key, (_, _, default) in protocol.CONFIG_LIMITS.items()}
        self.revision = 0
        self.manager_features: set = set()
        # An operator's open support request (answer.support_request), shown to
        # the administrators until they allow or refuse it
        self.support_request: Optional[dict] = None

    # --- Status file (read by `python -m core.manager status`) ---

    def _write_status(self, error: Optional[str] = None) -> None:
        """When the connection state or the error changes, or every STATUS_REFRESH."""
        now = time.monotonic()
        if (self.connected, error) == self._status[:2] and now - self._status[2] < STATUS_REFRESH:
            return
        self._status = (self.connected, error, now)
        try:
            ident.write_private("status.json", json.dumps({
                "connected": self.connected,
                "at": datetime.now(timezone.utc).isoformat(),
                "error": error,
            }).encode())
        except OSError:
            pass

    async def _set_connected(self, connected: bool, error: Optional[str] = None) -> None:
        if connected != self.connected:
            from core.events import service as events
            url = self.identity.manager_url if self.identity else ""
            if connected:
                logger.info("Manager: reporting to %s", url)
                events.system("manager.connected", f"reporting to the manager {url}", data={"url": url})
            else:
                events.system("manager.disconnected", f"the manager does not answer: {error}", level="warning")
        self.connected = connected
        await asyncio.to_thread(self._write_status, error)

    # --- Main loop ---

    async def run(self) -> None:
        self._wake = asyncio.Event()
        await asyncio.to_thread(self._load_persisted_results)
        failures = 0
        while True:
            try:
                self._state_mtime = await asyncio.to_thread(ident.state_mtime)
                identity = await asyncio.to_thread(ident.load_identity)
            except ManagerIdentityError as e:
                logger.error("Manager identity unreadable: %s", e)
                identity = None
            if identity is None or identity.revoked:
                self.identity = None
                await self._drop_client()
                interval = await self._poll_pending()
                if interval == 0:
                    continue  # approved: identity saved, report now
                await self._sleep(interval, wakeable=False)
                continue
            if self.identity is None or self.identity.instance_id != identity.instance_id:
                # Enrolled (again): the manager knows nothing of this agent yet
                self._caps_sent = False
                self._facts_sent = ""
                self._history_at = None
            self.identity = identity

            await self._maybe_renew(identity)
            wakeable = True
            try:
                delay = await self._report(identity)
                failures = 0
            except asyncio.CancelledError:
                raise
            except _Revoked:
                await self._revoked()
                continue
            except _Wait as w:
                logger.warning("Manager: %s, next report in %ds", w, int(w.seconds))
                await self._set_connected(False, str(w))
                delay, wakeable = w.seconds, False
            except Exception as e:
                if not isinstance(e, (httpx.HTTPError, OSError, protocol.ProtocolError,
                                      ManagerIdentityError, _Failed)):
                    logger.exception("Manager agent report error")
                error = f"{type(e).__name__}: {e}"
                # The first failure of a streak is a warning, the retries are debug
                (logger.debug if failures else logger.warning)("Manager: report failed: %s", error)
                failures += 1
                await self._drop_client()
                await self._set_connected(False, error)
                delay = min(self.config["backoff_max"], 5 * 2 ** min(failures, 8)) * random.uniform(0.5, 1.0)
                wakeable = False
            await self._sleep(delay, wakeable)

    async def _revoked(self) -> None:
        logger.error(
            "Manager: this instance was revoked by the manager. The agent stays stopped "
            "until a new enrollment (python -m core.manager enroll)."
        )
        await asyncio.to_thread(ident.mark_revoked)
        await self._set_connected(False, "revocata dal manager")
        self.support_request = None
        await self.session.close()
        await self._drop_client()
        # Support access opened by the manager goes now, not at its expiry:
        # hidden accounts, SSH grant and the sshd CA/drop-in (a new
        # enrollment installs them again at the next grant)
        try:
            from .support import cleanup_all
            await cleanup_all()
            logger.info("Manager: support access removed after the revocation")
        except Exception:
            logger.exception("Manager: support access not removed after the revocation")

    async def _poll_pending(self) -> Optional[float]:
        """
        A registration waiting for approval: check it. Returns 0 once
        approved, the seconds to the next check while pending, None when there
        is nothing to wait for (only a CLI change wakes the agent then).
        """
        pending = await asyncio.to_thread(ident.load_pending)
        if not pending or pending.get("status") != "pending":
            return None
        from .enroll import poll_registration
        try:
            status = await poll_registration()
        except Exception as e:
            logger.debug("Manager: registration check failed: %s", e)
            return self.config["backoff_max"]
        if status == "approved":
            logger.info("Manager: registration approved")
            return 0
        if status in ("rejected", "expired"):
            logger.error("Manager: registration %s by the manager. Register again with "
                         "python -m core.manager register --url ...", status)
            await asyncio.to_thread(self._write_status, f"registrazione {status}")
            return None
        return max(30, int(pending.get("poll_interval") or 60))

    def wake(self) -> None:
        """Report soon (a result to deliver, a change the manager must know)."""
        if self._wake is not None:
            self._wake.set()

    def facts_changed(self) -> None:
        """Something the facts describe changed now (an OS action): they are
        collected and sent with the next report, which comes soon."""
        self._facts_due = True
        self.wake()

    async def _sleep(self, timeout: Optional[float], wakeable: bool = True) -> None:
        """Sleep `timeout` seconds (forever if None), returning early when the
        enrollment state file changes or, if wakeable, after a wake()."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return
            if wakeable and self._wake.is_set():
                await asyncio.sleep(max(WAKE_DEBOUNCE, self._last_report + MIN_GAP - time.monotonic()))
                return
            step = STATE_POLL_INTERVAL if remaining is None else min(STATE_POLL_INTERVAL, remaining)
            if wakeable:
                try:
                    await asyncio.wait_for(self._wake.wait(), step)
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(step)
            if await asyncio.to_thread(ident.state_mtime) != self._state_mtime:
                return

    async def _maybe_renew(self, identity: ManagerIdentity) -> None:
        if time.monotonic() - self._last_renew_check < RENEW_CHECK_INTERVAL and self._last_renew_check:
            return
        self._last_renew_check = time.monotonic()
        from .enroll import renew, renewal_due
        try:
            if await asyncio.to_thread(identity.cert_expired):
                logger.error("Manager: client certificate expired, a new enrollment is required")
                return
            if await asyncio.to_thread(renewal_due, identity):
                await renew(identity)
        except Exception as e:
            logger.warning("Manager: certificate renewal failed (retried later): %s", e)
            self._last_renew_check = time.monotonic() - RENEW_CHECK_INTERVAL + 600

    # --- Report ---

    async def _http(self, identity: ManagerIdentity) -> httpx.AsyncClient:
        """One client, rebuilt when the certificate or the CAs change. The
        connection is kept only for a burst of reports (FAST next_in), not
        between ordinary ones."""
        key = await asyncio.to_thread(ident.file_mtimes, ("identity.pem", "ca.pem"))
        if self._client is None or key != self._client_key:
            await self._drop_client()
            ctx = await asyncio.to_thread(identity.ssl_context)
            self._client = httpx.AsyncClient(
                verify=ctx, timeout=_TIMEOUT,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=1, keepalive_expiry=15),
                headers={"User-Agent": f"madmin-agent/{MADMIN_VERSION}", "Content-Type": "application/json"})
            self._client_key = key
        return self._client

    async def _drop_client(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                pass

    def _end_move(self, identity: ManagerIdentity, url: str, ok: bool) -> None:
        """manager.relocate: keep the address that answered, or drop it."""
        if ok:
            identity.manager_url = url
            logger.info("Manager: now reporting to %s", url)
        else:
            logger.error("Manager: %s did not answer, staying on %s", url, identity.manager_url)
        identity.manager_url_next = ""
        ident.save_state(identity)
        # Our own change: not a reason to reload
        self._state_mtime = ident.state_mtime()

    async def _report(self, identity: ManagerIdentity) -> float:
        """One report; returns the seconds to the next one."""
        # A move being tried (manager.relocate) is one attempt: kept after an
        # answer from there, dropped on any failure before it
        trying = identity.manager_url_next
        url = trying or identity.manager_url
        settled = not trying
        try:
            body = await self._build(identity)
            client = await self._http(identity)
            self._last_report = time.monotonic()
            r = await client.post(f"{url}/agent/report", content=protocol.dumps(body))
            if r.status_code == 403:
                code = _refusal(r)
                if code == protocol.REFUSED_REVOKED:
                    raise _Revoked()
                if code == protocol.REFUSED_SUSPENDED:
                    raise _Wait(protocol.SUSPENDED_RETRY, "istanza sospesa dal manager")
            if r.status_code == 429:
                raise _Wait(protocol.clamp_seconds(r.headers.get("retry-after"), protocol.RETRY_AFTER_RANGE, 60),
                            "manager occupato")
            if r.status_code != 200:
                raise _Failed(f"HTTP {r.status_code}: {_refusal(r) or r.text[:100]}")
            answer = protocol.parse_report(r.content)
            if not settled:
                await asyncio.to_thread(self._end_move, identity, trying, True)
                settled = True
        finally:
            if not settled:
                await asyncio.to_thread(self._end_move, identity, trying, False)
        return await self._apply(identity, body, answer)

    async def _build(self, identity: ManagerIdentity) -> dict:
        self._wake.clear()
        now = time.monotonic()
        want = self._want
        mode = await asyncio.to_thread(policy.mode)
        if mode != self.mode:
            # The manager stored what the other mode shared: send it again
            self.mode = mode
            self._facts_sent = ""
            self._history_at = None
        presence = mode == protocol.MODE_PRESENCE
        caps = commands.capabilities()
        body = {
            "v": protocol.PROTOCOL_VERSION,
            "instance_id": identity.instance_id,
            "revision_min": protocol.PROTOCOL_REVISION_MIN,
            "revision_max": protocol.PROTOCOL_REVISION,
            "mode": mode,
            "caps_digest": protocol.caps_digest(caps, FEATURES),
        }
        if not self._caps_sent or want.get(protocol.WANT_CAPABILITIES):
            body["capabilities"] = caps
            body["features"] = FEATURES
        if not presence:
            body["stats"] = await collect_stats()

        if self._facts is None or self._facts_due or want.get(protocol.WANT_FACTS) \
                or now - self._facts_at >= self.config["facts_interval"]:
            self._facts_due = False
            self._facts = await collect_facts()
            self._facts_digest = facts_digest(self._facts)
            self._facts_at = now
        shared, digest = self._facts, self._facts_digest
        if presence:
            shared = protocol.presence_facts(self._facts)
            if self._shared[:2] != (self._facts_at, mode):
                self._shared = (self._facts_at, mode, facts_digest(shared))
            digest = self._shared[2]
        body["facts_digest"] = digest
        if digest != self._facts_sent or want.get(protocol.WANT_FACTS):
            body["facts"] = shared

        if not presence:
            from . import stats
            if self._history_at is None or now - self._history_at >= protocol.STATS_HISTORY_INTERVAL:
                history = await stats.history(24, protocol.STATS_HISTORY_POINTS)
                if history is not None:
                    body["stats_history"] = history
            detail = want.get(protocol.WANT_STATS_DETAIL)
            hours = detail.get("hours") if isinstance(detail, dict) else None
            if isinstance(hours, int) and not isinstance(hours, bool) and 1 <= hours <= 24:
                history = await stats.history(hours, DETAIL_POINTS)
                if history is not None:
                    body["stats_detail"] = history

        body["state"] = await self._state(presence)
        # Running and finished in one step (no await between them): a command
        # is always in one of the two lists, or the manager would think it lost
        body["state"]["commands"] = {"running": sorted(self._running)}
        results, size = [], 0
        for cmd_id, result in self._unacked.items():
            size += len(json.dumps(result))
            if results and size > protocol.RESULTS_BUDGET:
                break   # the rest goes with the next report
            results.append({"id": cmd_id, "result": result})
        body["results"] = results
        body["progress"] = [{"id": k, "progress": v} for k, v in self._progress.items()]
        return body

    async def _state(self, presence: bool = False) -> dict:
        """report.state: what the manager compares with what it believes
        (no support in presence-only mode)."""
        state: dict = {}
        try:
            state["ca"] = await asyncio.to_thread(ident.trusted_ca_fingerprints)
        except Exception as e:
            logger.warning("Manager: trusted CAs not readable: %s", e)
        if not presence:
            try:
                from .support import support_state
                state["support"] = await support_state()
            except Exception as e:
                logger.warning("Manager: support state not readable: %s", e)
        try:
            from .licenses import license_ids
            state["licenses"] = await asyncio.to_thread(license_ids)
        except Exception as e:
            logger.warning("Manager: licenses not readable: %s", e)
        from .update import update_state
        update = await update_state()
        if update is not None:
            state["update"] = update
        from .osactions import kernel_state
        kernel = await kernel_state()
        if kernel is not None:
            state["kernel"] = kernel
        try:
            from .autoupdate import report_state
            state["autoupdate"] = await asyncio.to_thread(report_state)
        except Exception as e:
            logger.warning("Manager: automatic update state not readable: %s", e)
        return state

    async def _apply(self, identity: ManagerIdentity, body: dict, answer: dict) -> float:
        revision = answer.get("revision")
        if not isinstance(revision, int) or not (
                protocol.PROTOCOL_REVISION_MIN <= revision <= protocol.PROTOCOL_REVISION):
            raise protocol.ProtocolError(f"revision {revision!r} chosen by the manager not spoken here")
        self.revision = revision
        features = answer.get("features")
        self.manager_features = {str(f)[:50] for f in features[:200]} if isinstance(features, list) else set()
        self.config.update(protocol.clamp_config(answer.get("config")))

        # What the manager stored
        if "capabilities" in body:
            self._caps_sent = True
        if "facts" in body:
            self._facts_sent = body["facts_digest"]
        if "stats_history" in body:
            self._history_at = time.monotonic()
        ack = answer.get("ack") if isinstance(answer.get("ack"), dict) else {}
        for cmd_id in (ack.get("results") if isinstance(ack.get("results"), list) else []):
            if isinstance(cmd_id, str):
                self._unacked.pop(cmd_id, None)
        for p in body["progress"]:
            if self._progress.get(p["id"]) is p["progress"]:
                del self._progress[p["id"]]
        want = answer.get("want")
        self._want = want if isinstance(want, dict) else {}
        presence = body.get("mode") == protocol.MODE_PRESENCE
        request = None if presence else _support_request(answer.get("support_request"))
        if request is not None and request["id"] in await asyncio.to_thread(policy.rejected):
            request = None
        self.support_request = request
        await self._set_connected(True)

        if "updates" in answer:
            from .autoupdate import set_rollout
            await asyncio.to_thread(set_rollout, answer["updates"])
        if isinstance(answer.get("update_confirm"), str):
            from .update import confirm
            if await confirm(answer["update_confirm"]):
                logger.info("Manager: update to %s confirmed", answer["update_confirm"])
        if isinstance(answer.get("kernel_confirm"), str):
            from .osactions import kernel_confirm
            if await kernel_confirm(answer["kernel_confirm"]):
                logger.info("Manager: kernel %s confirmed, now the default", answer["kernel_confirm"])
                self.facts_changed()
        if answer.get("ca_bundle"):
            try:
                added = await asyncio.to_thread(ident.accept_ca_bundle, str(answer["ca_bundle"]).encode())
                if added:
                    logger.info("Manager: new CA trusted (%s)", ", ".join(fp[:16] for fp in added))
                    self.wake()
            except ManagerIdentityError as e:
                logger.warning("Manager: CA bundle refused: %s", e)

        manager_host = urlsplit(identity.manager_url).hostname or ""
        cmds = answer.get("commands")
        for payload in (cmds if isinstance(cmds, list) else [])[:_MAX_COMMANDS]:
            cmd_id = payload.get("id") if isinstance(payload, dict) else None
            if isinstance(cmd_id, str) and 1 <= len(cmd_id) <= 64:
                self.dispatch(cmd_id, payload, manager_host)
        if answer.get("open_session") is True and not presence:
            self.session.open(identity)

        next_in = protocol.clamp_seconds(answer.get("next_in"), protocol.NEXT_IN_RANGE,
                                         self.config["presence_interval" if presence else "report_interval"])
        return next_in * random.uniform(1 - JITTER, 1 + JITTER)

    # --- Commands ---

    def _load_persisted_results(self) -> None:
        """Results that survived a restart: answered again in the next reports
        (the manager ignores the ones it already has)."""
        raw = ident.read_file("results.json")
        if not raw:
            return
        try:
            for cmd_id, result in json.loads(raw):
                self._results[cmd_id] = result
                self._unacked[cmd_id] = result
        except (ValueError, TypeError):
            pass

    def _persist_result(self, cmd_id: str, result: dict) -> None:
        raw = ident.read_file("results.json")
        try:
            kept = json.loads(raw) if raw else []
        except ValueError:
            kept = []
        kept = [e for e in kept if e[0] != cmd_id][-(_PERSISTED_RESULTS - 1):] + [[cmd_id, result]]
        ident.write_private("results.json", json.dumps(kept).encode())

    def dispatch(self, cmd_id: str, payload: dict, manager_host: str,
                 reply: Optional[Callable[[str], None]] = None) -> None:
        """A command from an answer (reply None: progress and result go in the
        reports) or from the session (reply sends a frame on it)."""
        if cmd_id in self._results:
            if reply is not None:
                reply(protocol.frame(protocol.CMD_RESULT, self._results[cmd_id], cmd_id))
            else:
                self._unacked[cmd_id] = self._results[cmd_id]
                self.wake()
            return
        if cmd_id in self._running:
            # Sent again while still running: the result follows
            if reply is not None:
                reply(protocol.frame(protocol.CMD_PROGRESS, {"state": "running"}, cmd_id))
            return
        self._running.add(cmd_id)
        spawn_background(self._run_command(cmd_id, payload, manager_host, reply), f"manager-cmd-{cmd_id[:8]}")

    async def _run_command(self, cmd_id: str, payload: dict, manager_host: str,
                           reply: Optional[Callable[[str], None]]) -> None:
        if reply is not None:
            def progress(data: dict) -> None:
                reply(protocol.frame(protocol.CMD_PROGRESS, data, cmd_id))
        else:
            def progress(data: dict) -> None:
                self._progress[cmd_id] = data
        try:
            result = await commands.execute(cmd_id, payload, manager_host, progress=progress)
        finally:
            self._running.discard(cmd_id)
            self._progress.pop(cmd_id, None)
        self._results[cmd_id] = result
        while len(self._results) > _RESULT_CACHE:
            self._results.popitem(last=False)
        if commands.persists_result(payload.get("name")):
            await asyncio.to_thread(self._persist_result, cmd_id, result)
        if reply is not None:
            # On the session only: if it is gone, the manager's caller gave up
            reply(protocol.frame(protocol.CMD_RESULT, result, cmd_id))
            return
        self._unacked[cmd_id] = result
        while len(self._unacked) > _UNACKED_MAX:
            self._unacked.popitem(last=False)
        self.wake()


manager_agent = ManagerAgent()


def load_command_handlers() -> None:
    """Register the commands implemented by the other modules of the package."""
    from . import backups, licenses, osactions, relocate, support, tunnel, update  # noqa: F401
