"""Automatic updates (core.manager.autoupdate): which release, which night,
the manager's ring and hold, the end of support and its one postponement,
what happens after an attempt."""
import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from config import get_settings
from core.manager import autoupdate, policy, protocol, update, updates

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
T = NOW.timestamp()
WINDOW = (3, 0, timezone.utc)
SRC = {"kind": "manager", "url": "https://m.example/agent", "ssl": lambda: None}


def iso(days: float) -> str:
    return (NOW + timedelta(days=days)).isoformat(timespec="seconds")


def entry(release_id, security="none", published=-1.0, supported=180, **over) -> dict:
    e = {"release_id": release_id, "version": release_id.split("+")[0],
         "file_sha256": hashlib.sha256(release_id.encode()).hexdigest(), "file_size": 10, "channel": "stable",
         "security": security, "fixes": [], "published_at": iso(published), "supported_until": iso(supported)[:10],
         "withdrawn": False}
    e.update(over)
    return e


def index(*entries) -> dict:
    return {"format": 1, "serial": 5, "issued_at": iso(-2), "expires": iso(100), "releases": list(entries)}


CURRENT = entry("2.47.0+aaa", published=-30)


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    monkeypatch.setattr(autoupdate, "build_info", lambda: {"layout": 1, "release_id": "2.47.0+aaa"})
    monkeypatch.setattr(autoupdate, "MADMIN_VERSION", "2.47.0")
    monkeypatch.setattr(autoupdate, "instance_key", lambda: "0f8fad5b-d9cb-469f-a165-70867728950e")
    monkeypatch.setattr(autoupdate, "_window", lambda: WINDOW)
    monkeypatch.setattr(updates, "source", lambda: SRC)
    monkeypatch.setattr(updates, "channel", lambda: "stable")
    return tmp_path


def plan(idx, now=T, sent=None, data=None):
    data = data if data is not None else {"attempts": {}, "unavailable": {}}
    return autoupdate.plan(idx, data, now, WINDOW, sent if sent is not None else {"ring": 2, "hold": []})


def at(p) -> datetime:
    return datetime.fromisoformat(p["at"])


# --- Rings, spread ---

def test_ring_and_spread():
    rings = {protocol.update_ring(f"id-{i}") for i in range(200)}
    assert rings == {1, 2, 3}                          # 0 is for canaries only
    assert protocol.update_ring("id-1", canary=True) == 0 and protocol.update_ring("id-1", rings=1) == 0
    assert protocol.update_ring("id-1", rings=99) < protocol.UPDATE_RINGS_MAX
    assert protocol.update_ring("id-7") == protocol.update_ring("id-7")
    # the manager's label canary, one reading for rings and rollouts
    for value, canary in ((None, False), ("", False), (" 0 ", False), ("False", False), ("no", False),
                          ("OFF", False), (False, False), (0, False), ("true", True), ("si", True),
                          ("yes", True), ("1", True), (True, True), ("x", True)):
        assert protocol.is_canary(value) is canary, value
    assert 0 <= autoupdate.spread("2.48.0+bbb") < 60
    assert autoupdate.spread("2.48.0+bbb") == autoupdate.spread("2.48.0+bbb")
    assert protocol.parse_updates({"ring": 1, "hold": ["2.48.0+bbb", "../x", 3]}) == {"ring": 1, "hold": ["2.48.0+bbb"]}
    for bad in (None, {"ring": -1}, {"ring": protocol.UPDATE_RINGS_MAX}, {"ring": True}, {"hold": []}):
        assert protocol.parse_updates(bad) is None


# --- Security ---

def test_security_release_in_the_ring_night():
    sec = entry("2.48.0+bbb", security="high", published=-0.5)
    p = plan(index(CURRENT, sec, entry("2.48.1+ccc", published=-0.2)))
    assert p["release_id"] == "2.48.0+bbb" and p["reason"] == "security" and p["sha256"] == sec["file_sha256"]
    earliest = NOW + timedelta(days=-0.5 + 2)          # published + ring 2
    assert earliest <= at(p) < earliest + timedelta(days=1)
    assert at(p).hour == 3 and at(p).minute == autoupdate.spread("2.48.0+bbb")
    # canaries the first night, the newest security release wins
    newer = entry("2.49.0+ddd", security="critical", published=-0.1)
    p0 = plan(index(CURRENT, sec, newer), sent={"ring": 0, "hold": []})
    assert p0["release_id"] == "2.49.0+ddd" and at(p0) < NOW + timedelta(days=1)
    # no security release: nothing (feature releases are not automatic)
    assert plan(index(CURRENT, entry("2.48.0+bbb"))) is None


def test_missed_window_moves_to_the_next():
    idx = index(CURRENT, entry("2.48.0+bbb", security="high", published=-20))
    p = plan(idx)                                      # noon: the next night
    assert NOW < at(p) < NOW + timedelta(days=1)
    early = datetime(2026, 12, 10, 5, 0, tzinfo=timezone.utc)
    p = plan(idx, now=early.timestamp())               # the window of this night is still due
    assert early - autoupdate.MISSED_AFTER <= at(p) <= early


def test_what_is_never_planned(monkeypatch):
    for e in (entry("2.48.0+bbb", security="high", withdrawn=True),
              entry("2.48.0+bbb", security="high", channel="candidate"),
              entry("2.46.0+bbb", security="high"),
              entry("2.47.0+bbb", security="high")):       # same version, other build
        assert plan(index(CURRENT, e)) is None
    monkeypatch.setattr(updates, "channel", lambda: "candidate")
    assert plan(index(CURRENT, entry("2.48.0+bbb", security="high", channel="candidate")))["release_id"] == "2.48.0+bbb"
    expired = {**index(CURRENT, entry("2.48.0+bbb", security="high")), "expires": iso(-1)}
    assert plan(expired) is None
    monkeypatch.setattr(updates, "source", lambda: None)
    assert plan(index(CURRENT, entry("2.48.0+bbb", security="high"))) is None
    assert plan(None) is None


def test_hold_at_most_seven_days():
    idx = index(CURRENT, entry("2.48.0+bbb", security="high", published=-3))
    held = {"ring": 1, "hold": ["2.48.0+bbb"]}
    assert plan(idx, sent=held) is None
    later = T + 5 * 86400                              # 8 days after publication
    p = plan(idx, now=later, sent=held)
    assert p["release_id"] == "2.48.0+bbb" and at(p).timestamp() >= later - autoupdate.MISSED_AFTER.total_seconds()


def test_tried_and_unavailable_releases():
    idx = index(CURRENT, entry("2.48.0+bbb", security="high"))
    assert plan(idx, data={"attempts": {"2.48.0+bbb": {"at": 1, "result": "rolled_back"}}, "unavailable": {}}) is None
    gone = {"attempts": {}, "unavailable": {"2.48.0+bbb": int(T - 3600)}}
    assert plan(idx, data=gone) is None
    gone["unavailable"]["2.48.0+bbb"] = int(T - autoupdate.UNAVAILABLE_FOR - 1)
    assert plan(idx, data=gone) is not None


# --- End of support ---

def test_end_of_support_and_postponement(monkeypatch):
    old = entry("2.47.0+aaa", published=-200, supported=-20)
    idx = index(old, entry("2.48.0+bbb", published=-60), entry("2.49.0+ccc", published=-10))
    p = plan(idx)
    assert p["reason"] == "eol" and p["release_id"] == "2.49.0+ccc"
    # not yet past the grace days: nothing
    assert plan(index(entry("2.47.0+aaa", supported=-5), entry("2.49.0+ccc"))) is None

    monkeypatch.setattr(updates, "cached", lambda: idx)
    monkeypatch.setattr(autoupdate.time, "time", lambda: T)
    info = autoupdate.eol_info(idx)
    assert info["can_postpone"] and info["postponed"] is None
    got = autoupdate.postpone("ann")
    assert got["until"] == int(T + protocol.EOL_POSTPONE_DAYS * 86400) and got["by"] == "ann"
    assert plan(idx) is None                           # postponed beyond tomorrow
    with pytest.raises(ValueError):                    # once per release
        autoupdate.postpone("bob")
    assert policy.eol_postponement("2.47.0+aaa")["by"] == "ann"
    # a security release still comes in its night
    sec = entry("2.48.1+ddd", security="high", published=-0.5)
    assert plan(index(old, sec))["reason"] == "security"


def test_postpone_only_near_the_end(monkeypatch):
    monkeypatch.setattr(autoupdate.time, "time", lambda: T)
    idx = index(entry("2.47.0+aaa", supported=90), entry("2.49.0+ccc"))
    monkeypatch.setattr(updates, "cached", lambda: idx)
    with pytest.raises(ValueError):
        autoupdate.postpone("ann")
    monkeypatch.setattr(updates, "cached", lambda: index(entry("2.46.0+zzz"), entry("2.49.0+ccc")))
    with pytest.raises(ValueError):                    # installed release not in the index
        autoupdate.postpone("ann")


# --- Standalone instance, custom repository ---

def custom(check):
    return {"kind": "custom", "url": "https://repo.example/repo", "ssl": lambda: None, "check": check}


def test_standalone_installs_security_only_when_chosen(monkeypatch):
    idx = index(CURRENT, entry("2.48.0+bbb", security="high", published=-10))
    for check in ("off", "notify"):
        monkeypatch.setattr(updates, "source", lambda c=check: custom(c))
        assert plan(idx) is None
    monkeypatch.setattr(updates, "source", lambda: custom("security_auto"))
    # no manager: a ring or hold from an old rollout is not followed
    p = plan(idx, sent={"ring": 0, "hold": ["2.48.0+bbb"]})
    assert p["release_id"] == "2.48.0+bbb" and p["reason"] == "security"
    # the end of support is never forced
    old = entry("2.47.0+aaa", published=-200, supported=-60)
    assert plan(index(old, entry("2.49.0+ccc", published=-10))) is None


def test_standalone_end_of_support_is_a_banner(monkeypatch):
    monkeypatch.setattr(updates, "source", lambda: custom("notify"))
    monkeypatch.setattr(autoupdate.time, "time", lambda: T)
    monkeypatch.setattr(updates, "build_info", lambda: {"layout": 1, "release_id": "2.47.0+aaa"})
    monkeypatch.setattr(updates, "MADMIN_VERSION", "2.47.0")
    idx = index(entry("2.47.0+aaa", published=-200, supported=-5),
                entry("2.48.0+bbb", security="critical", published=-2))
    monkeypatch.setattr(updates, "cached", lambda: idx)
    info = autoupdate.eol_info(idx)
    assert info["forced_at"] is None and not info["can_postpone"]
    with pytest.raises(ValueError):
        autoupdate.postpone("ann")
    b = autoupdate.banner()
    assert b["eol"]["forced_at"] is None and b["planned"] is None
    assert "repository" not in b                       # shown in Settings only
    assert b["available"] == {"version": "2.48.0", "security": "critical"}
    st = autoupdate.status()
    assert st["check"] == "notify" and not st["enabled"] and st["held"] == []
    # with a manager: nothing "available" (installed by itself)
    monkeypatch.setattr(updates, "source", lambda: SRC)
    b = autoupdate.banner()
    assert b["available"] is None and b["eol"]["forced_at"]


# --- Execution ---

def test_tick_installs_once_and_follows(monkeypatch):
    idx = index(CURRENT, entry("2.48.0+bbb", security="high", published=-10))
    monkeypatch.setattr(updates, "cached", lambda: idx)
    journal = {}

    async def state():
        return journal or None
    monkeypatch.setattr(update, "update_state", state)
    calls = []

    async def install(release_id, sha256, command_id, src=None, **kw):
        calls.append((release_id, sha256, src["url"]))
        return {"release_id": release_id, "started": True}
    monkeypatch.setattr(update, "install", install)

    due = at(plan(idx, sent={})).timestamp() + 60
    assert asyncio.run(autoupdate.tick(now=due - 120))["release_id"] == "2.48.0+bbb" and calls == []
    asyncio.run(autoupdate.tick(now=due))
    assert calls == [("2.48.0+bbb", idx["releases"][1]["file_sha256"], SRC["url"])]
    data = autoupdate._load()
    assert data["last"]["result"] == "started" and data["last"]["reason"] == "security" and data["planned"] is None
    assert autoupdate.report_state()["last"] == {"release_id": "2.48.0+bbb", "reason": "security",
                                                 "at": int(due), "result": "started"}
    journal.update(release_id="2.48.0+bbb", result="rolled_back")
    asyncio.run(autoupdate.tick(now=due + 300))
    assert len(calls) == 1                             # not tried again
    data = autoupdate._load()
    assert data["last"]["result"] == "rolled_back" and data["attempts"]["2.48.0+bbb"]["result"] == "rolled_back"


def test_tick_skips_a_release_the_repository_lacks(monkeypatch):
    idx = index(CURRENT, entry("2.48.0+bbb", security="high", published=-10))
    monkeypatch.setattr(updates, "cached", lambda: idx)

    async def state():
        return None
    monkeypatch.setattr(update, "update_state", state)

    async def install(*a, **kw):
        raise update.DownloadError("HTTP 404", 404)
    monkeypatch.setattr(update, "install", install)
    due = at(plan(idx, sent={})).timestamp() + 60
    asyncio.run(autoupdate.tick(now=due))
    data = autoupdate._load()
    assert data["unavailable"]["2.48.0+bbb"] == int(due) and data.get("last") is None
    assert data["attempts"] == {} and data["planned"] is None


def test_rollout_from_the_manager():
    autoupdate.set_rollout({"ring": 0, "hold": ["2.48.0+bbb"]})
    assert autoupdate.rollout() == {"ring": 0, "hold": ["2.48.0+bbb"]} and autoupdate.ring() == 0
    autoupdate.set_rollout({"ring": "x"})              # ignored
    assert autoupdate.ring() == 0
    path = autoupdate.ident.read_file(autoupdate.ROLLOUT_FILE)
    assert json.loads(path) == {"ring": 0, "hold": ["2.48.0+bbb"]}
