"""Firewall commit-confirm (core/firewall/commit.py): which changes go on
trial, who is asked to confirm, and the mock daemon's pending state."""
import asyncio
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
