"""Firewall commit-confirm (core/firewall/commit.py): which changes go on
trial, who is asked to confirm, and the mock daemon's pending state."""
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from core.firewall import commit
from core.madmind.client import MockMadmindClient
from core.versions.service import current_actor


def ruleset(input_port="22", forward_port="80", lan="10.0.0.0/24"):
    def chain(name, hook, port):
        return {"name": name, "hook": hook, "rules": [
            {"matches": [{"type": "dport", "proto": "tcp", "ports": port}], "action": {"type": "accept"}}]}
    return {
        "sets": [{"name": "lan", "elements": [lan]}],
        "chains": [chain("input", "input", input_port), chain("forward", "forward", forward_port),
                   {"name": "prerouting", "hook": "prerouting", "rules": []}],
    }


def test_first_load_needs_confirm():
    assert commit.needs_confirm(None, ruleset())


def test_same_ruleset_needs_no_confirm():
    assert not commit.needs_confirm(ruleset(), ruleset())


def test_forward_only_change_needs_no_confirm():
    assert not commit.needs_confirm(ruleset(), ruleset(forward_port="443"))


def test_input_change_needs_confirm():
    assert commit.needs_confirm(ruleset(), ruleset(input_port="2222"))


def test_log_rule_needs_no_confirm():
    # logging blocked packets on the input drop never changes how the machine is reached
    after = ruleset()
    after["chains"][0]["rules"].append({"limit": {"rate": 10, "per": "second", "burst": 20},
                                        "action": {"type": "log", "prefix": "MB input ", "group": 1}})
    assert not commit.needs_confirm(ruleset(), after)


def test_traffic_mark_needs_no_confirm():
    # turning the traffic log on for an input rule adds only a ct mark on the traffic bits
    after = ruleset()
    after["chains"][0]["rules"].insert(0, {
        "matches": [{"type": "dport", "proto": "tcp", "ports": "22"}],
        "action": {"type": "set_ct_mark", "value": 7, "mask": 0x0000FFFF}})
    assert not commit.needs_confirm(ruleset(), after)
    # any other mark still counts
    other = ruleset()
    other["chains"][0]["rules"].insert(0, {"action": {"type": "set_ct_mark", "value": 1, "mask": 0x00FF0000}})
    assert commit.needs_confirm(ruleset(), other)


def test_set_change_needs_confirm():
    assert commit.needs_confirm(ruleset(), ruleset(lan="10.0.1.0/24"))


def test_management_view_ignores_chain_order():
    a = ruleset()
    b = dict(a, chains=list(reversed(a["chains"])))
    assert commit.management_view(a) == commit.management_view(b)
    assert commit.management_view(None) == ""


@pytest.mark.parametrize("actor,kind,expected", [
    ("admin", "apply", True),
    ("admin", "rollback", True),
    ("admin", "restore", False),
    ("manager:ops", "apply", False),
    (None, "apply", False),
    ("", "apply", False),
])
def test_wants_confirm(actor, kind, expected):
    token = current_actor.set(actor)
    try:
        assert commit.wants_confirm(kind) is expected
    finally:
        current_actor.reset(token)


def test_deadline():
    assert commit.deadline(None) is None
    assert commit.deadline({"pending_until": None}) is None
    assert commit.deadline({"pending_until": 1_800_000_000}) == datetime.fromtimestamp(1_800_000_000, tz=timezone.utc)


def test_mock_pending_confirm():
    c = MockMadmindClient()
    reply = asyncio.run(c.call("firewall_apply_pending", {"ruleset": ruleset(), "confirm_timeout": 60}))
    assert reply["pending_until"] is not None
    status = asyncio.run(c.call("firewall_status"))
    assert status["pending_until"] == reply["pending_until"]
    # A plain apply while pending stays pending
    assert asyncio.run(c.call("firewall_apply", ruleset()))["pending_until"] == reply["pending_until"]
    assert asyncio.run(c.call("firewall_confirm")) == {"confirmed": True}
    status = asyncio.run(c.call("firewall_status"))
    assert status["pending_until"] is None
    assert status["last_commit"]["outcome"] == "confirmed"
    assert asyncio.run(c.call("firewall_confirm")) == {"confirmed": False}


def test_mock_pending_rollback_and_timeout():
    c = MockMadmindClient()
    asyncio.run(c.call("firewall_apply_pending", {"ruleset": ruleset(), "confirm_timeout": 60}))
    assert asyncio.run(c.call("firewall_rollback")) == {"rolled_back": True}
    assert asyncio.run(c.call("firewall_status"))["last_commit"]["reason"] == "request"

    asyncio.run(c.call("firewall_apply_pending", {"ruleset": ruleset(), "confirm_timeout": 60}))
    c.pending_until = 1  # long past
    status = asyncio.run(c.call("firewall_status"))
    assert status["pending_until"] is None
    assert status["last_commit"] == {"outcome": "rolled_back", "reason": "timeout", "at": status["last_commit"]["at"]}


def _sess(decision, sport=7443, dport=7443, proto=6):
    return {"proto": proto, "orig": {"dport": dport}, "reply": {"sport": sport}, "verdict": {"decision": decision}}


@pytest.mark.parametrize("sessions,expected", [
    ([_sess("denied")], "denied"),
    ([_sess("allowed")], "allowed"),
    ([_sess("uncertain")], "uncertain"),
    ([], "uncertain"),
    # another service of the machine still open says nothing about the panel
    ([_sess("allowed", sport=22, dport=22), _sess("denied")], "denied"),
    ([_sess("allowed", sport=22, dport=22)], "uncertain"),
    # the panel behind a port forward: the port on the reply side counts
    ([_sess("denied", dport=8443)], "denied"),
    # one address of the machine still answers
    ([_sess("denied"), _sess("allowed")], "allowed"),
    ([_sess("denied"), _sess("uncertain")], "uncertain"),
])
def test_panel_verdict(sessions, expected):
    assert commit.panel_verdict(sessions, 7443) == expected


class _Daemon(MockMadmindClient):
    def __init__(self, sessions):
        super().__init__()
        self.sessions, self.asked = sessions, []

    async def call(self, method, params=None, timeout=10.0):
        if method == "sessions_list":
            self.asked.append(params["src"])
            return {"total": len(self.sessions), "truncated": False, "sessions": self.sessions}
        return await super().call(method, params, timeout)


def _trial(monkeypatch, sessions):
    """A change on trial, the panel on 7443, the database left out."""
    from core import madmind
    from core.events import service as events
    from core.settings.service import network_service
    from core.versions import service as versions
    daemon = _Daemon(sessions)

    async def port():
        return 7443

    async def resolved(outcome):
        return 1

    @asynccontextmanager
    async def editing():
        yield None

    monkeypatch.setattr(commit, "_editing", editing)
    monkeypatch.setattr(madmind, "get_client", lambda: daemon)
    monkeypatch.setattr(network_service, "_get_current_port", port)
    monkeypatch.setattr(versions, "resolve_pending", resolved)
    monkeypatch.setattr(events, "user", lambda *a, **k: None)
    monkeypatch.setattr(commit, "_awaiting", True)
    asyncio.run(daemon.call("firewall_apply_pending", {"ruleset": ruleset(), "confirm_timeout": 60}))
    return daemon


def test_confirm_refused_when_the_client_would_lose_the_panel(monkeypatch):
    """2.30.1: the request arrives on a connection that was already open."""
    daemon = _trial(monkeypatch, [_sess("denied")])
    with pytest.raises(commit.ConfirmRefused) as e:
        asyncio.run(commit.confirm("192.0.2.10"))
    assert not e.value.uncertain and daemon.asked == ["192.0.2.10"]
    assert daemon.pending_until is not None, "still on trial"
    assert asyncio.run(commit.confirm("192.0.2.10", force=True))["outcome"] == "confirmed"
    assert daemon.pending_until is None


def test_confirm_warns_when_access_is_unknown(monkeypatch):
    daemon = _trial(monkeypatch, [])
    with pytest.raises(commit.ConfirmRefused) as e:
        asyncio.run(commit.confirm("192.0.2.10"))
    assert e.value.uncertain and daemon.pending_until is not None


@pytest.mark.parametrize("client,sessions", [
    ("192.0.2.10", [_sess("allowed")]), ("127.0.0.1", []), ("2001:db8::1", []), (None, []),
])
def test_confirm_goes_through(monkeypatch, client, sessions):
    daemon = _trial(monkeypatch, sessions)
    assert asyncio.run(commit.confirm(client))["outcome"] == "confirmed"
    assert daemon.pending_until is None


def test_guard_without_trial_is_noop(monkeypatch):
    monkeypatch.setattr(commit, "_awaiting", False)
    asyncio.run(commit.guard())


def test_guard_refuses_after_madmind_rolled_back(monkeypatch):
    from core.firewall.naming import FirewallError

    async def status():
        return {"pending_until": None, "last_commit": {"outcome": "rolled_back", "reason": "timeout"}}

    monkeypatch.setattr(commit, "_awaiting", True)
    monkeypatch.setattr(commit, "madmind_status", status)
    with pytest.raises(FirewallError):
        asyncio.run(commit.guard())


def test_guard_allows_while_still_pending(monkeypatch):
    async def status():
        return {"pending_until": 2_000_000_000, "last_commit": None}

    monkeypatch.setattr(commit, "_awaiting", True)
    monkeypatch.setattr(commit, "madmind_status", status)
    asyncio.run(commit.guard())


class LockSession:
    """Answers the advisory lock statements; `taken`: another transaction has it."""

    def __init__(self, taken):
        self.taken, self.sql = taken, []

    async def execute(self, statement, _params=None):
        self.sql.append(str(statement))
        return type("R", (), {"scalar": lambda _s: not self.taken})()


def test_one_counters_snapshot_at_a_time(monkeypatch):
    """The rows a snapshot adds are not visible before its commit: another one
    is skipped meanwhile, only an apply waits."""
    from core.firewall.orchestrator import firewall_orchestrator as orchestrator
    done = []

    async def snapshot(session, _zero):
        done.append(session)
    monkeypatch.setattr(orchestrator, "_snapshot_counters", snapshot)
    busy, free = LockSession(True), LockSession(False)
    asyncio.run(orchestrator.snapshot_counters(busy))
    assert done == [] and "pg_try_advisory_xact_lock" in busy.sql[0]
    asyncio.run(orchestrator.snapshot_counters(free))
    asyncio.run(orchestrator.snapshot_counters(busy, wait=True))
    assert done == [free, busy] and "pg_advisory_xact_lock" in busy.sql[-1]
