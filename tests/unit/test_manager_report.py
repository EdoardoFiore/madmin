"""The manager agent's report (protocol v1, 2.43.0) against a fake manager:
what goes in a report, what the answer changes, the refusals."""
import asyncio
import json
import time

import httpx
import pytest

from core.manager import client as mclient
from core.manager import protocol, stats
from core.manager.identity import ManagerIdentity


def identity(**kw) -> ManagerIdentity:
    return ManagerIdentity(instance_id="0f8fad5b-d9cb-469f-a165-70867728950e",
                           manager_url="https://manager.example:8443", revoked=False,
                           enrolled_at="", backup_passphrase="x", **kw)


def answer(**extra) -> dict:
    return {"v": 1, "revision": 1, "config": {}, "ack": {"results": []}, "commands": [], "next_in": 60, **extra}


class FakeManager:
    def __init__(self):
        self.reports = []
        self.urls = []
        self.answers = []   # (status, json or text, headers)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        self.reports.append(json.loads(request.content))
        status, content, headers = self.answers.pop(0) if self.answers else (200, answer(), {})
        if isinstance(content, dict):
            return httpx.Response(status, json=content, headers=headers)
        return httpx.Response(status, text=content, headers=headers)


@pytest.fixture
def fake():
    return FakeManager()


@pytest.fixture
def agent(monkeypatch, fake):
    a = mclient.ManagerAgent()
    a._wake = asyncio.Event()
    facts = {"hostname": "fw1"}

    async def http(_identity):
        return httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))

    async def state(presence=False):
        return {"ca": ["ab" * 32]} if presence else {"ca": ["ab" * 32], "support": {"ui": []}}

    async def connected(value, error=None):
        a.connected = value

    async def history(hours, points):
        return {"hours": hours, "system": {"t": [], "cpu": [], "ram": [], "disk": []}, "network": {}}

    async def collect_stats():
        return {"cpu_percent": 1.5}

    async def collect_facts():
        return dict(facts)

    monkeypatch.setattr(a, "_http", http)
    monkeypatch.setattr(a, "_state", state)
    monkeypatch.setattr(a, "_set_connected", connected)
    monkeypatch.setattr(stats, "history", history)
    monkeypatch.setattr(mclient, "collect_stats", collect_stats)
    monkeypatch.setattr(mclient, "collect_facts", collect_facts)
    monkeypatch.setattr(mclient.ident, "save_state", lambda i: None)
    monkeypatch.setattr(mclient.ident, "state_mtime", lambda: ())
    a.facts = facts
    return a


async def _until(cond, timeout=2.0):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            raise AssertionError("condition not met")
        await asyncio.sleep(0.01)


async def test_digests_instead_of_lists(agent, fake):
    await agent._report(identity())
    first = fake.reports[-1]
    assert fake.urls[-1] == "https://manager.example:8443/agent/report"
    assert first["v"] == protocol.PROTOCOL_VERSION and first["instance_id"] == identity().instance_id
    assert isinstance(first["capabilities"], dict) and first["caps_digest"]
    assert first["facts"] == {"hostname": "fw1"} and first["stats"] == {"cpu_percent": 1.5}
    assert first["stats_history"]["hours"] == 24
    assert first["state"]["commands"] == {"running": []}
    await agent._report(identity())
    second = fake.reports[-1]
    # The manager stored them: only the digests now
    assert "capabilities" not in second and "facts" not in second and "stats_history" not in second
    assert second["facts_digest"] == first["facts_digest"] and second["caps_digest"] == first["caps_digest"]
    agent.facts["hostname"] = "fw2"
    agent.facts_changed()
    assert agent._wake.is_set()
    await agent._report(identity())
    assert fake.reports[-1]["facts"] == {"hostname": "fw2"}


async def test_wanted_lists_and_unknown_fields(agent, fake):
    fake.answers.append((200, answer(want={"capabilities": True, "facts": True, "stats_detail": {"hours": 2},
                                           "want.from.the.future": 1},
                                     config={"report_interval": 5, "setting.from.the.future": 1},
                                     field_from_the_future=[1]), {}))
    await agent._report(identity())
    assert agent.config["report_interval"] == 30       # clamped to its range
    await agent._report(identity())
    body = fake.reports[-1]
    assert "capabilities" in body and "facts" in body and body["stats_detail"]["hours"] == 2
    await agent._report(identity())
    assert not {"capabilities", "facts", "stats_detail"} & set(fake.reports[-1])


async def test_results_until_acknowledged(agent, fake):
    cmd = {"id": "c1", "name": protocol.CMD_PING, "args": {}, "operator": "ann", "exp": int(time.time()) + 60}
    fake.answers.append((200, answer(commands=[cmd]), {}))
    await agent._report(identity())
    await _until(lambda: "c1" in agent._unacked)
    assert agent._wake.is_set()                         # a result: report soon
    await agent._report(identity())
    sent = fake.reports[-1]["results"]
    assert [r["id"] for r in sent] == ["c1"] and sent[0]["result"]["ok"] is True
    # Not acknowledged: sent again
    fake.answers.append((200, answer(ack={"results": ["c1"]}), {}))
    await agent._report(identity())
    assert [r["id"] for r in fake.reports[-1]["results"]] == ["c1"]
    await agent._report(identity())
    assert fake.reports[-1]["results"] == []
    # Sent again by the manager (it lost the answer): the cached result, not a second run
    fake.answers.append((200, answer(commands=[cmd]), {}))
    await agent._report(identity())
    assert "c1" in agent._unacked and "c1" not in agent._running


async def test_unknown_command_and_argument(agent, fake):
    exp = int(time.time()) + 60
    fake.answers.append((200, answer(commands=[
        {"id": "u1", "name": "command.from.the.future", "args": {}, "operator": "ann", "exp": exp},
        {"id": "u2", "name": protocol.CMD_PING, "args": {"argument_from_the_future": 1}, "operator": "ann", "exp": exp},
        {"id": "u3", "name": protocol.CMD_PING, "args": {}, "operator": "ann", "exp": int(time.time()) - 5},
    ]), {}))
    await agent._report(identity())
    await _until(lambda: {"u1", "u2", "u3"} <= set(agent._unacked))
    codes = {k: protocol.error_parts(v)[0] for k, v in agent._unacked.items()}
    assert codes == {"u1": protocol.ERR_UNSUPPORTED, "u2": protocol.ERR_INVALID_ARGS, "u3": protocol.ERR_EXPIRED}


async def test_refusals(agent, fake):
    fake.answers.append((403, {"code": protocol.REFUSED_REVOKED}, {}))
    with pytest.raises(mclient._Revoked):
        await agent._report(identity())
    # A 403 from nginx (HTML) is not a revocation
    fake.answers.append((403, "<html>403 Forbidden</html>", {}))
    with pytest.raises(mclient._Failed):
        await agent._report(identity())
    fake.answers.append((403, {"code": protocol.REFUSED_SUSPENDED}, {}))
    with pytest.raises(mclient._Wait) as e:
        await agent._report(identity())
    assert e.value.seconds == protocol.SUSPENDED_RETRY
    fake.answers.append((429, {"detail": "busy"}, {"Retry-After": "999999"}))
    with pytest.raises(mclient._Wait) as e:
        await agent._report(identity())
    assert e.value.seconds == protocol.RETRY_AFTER_RANGE[1]
    fake.answers.append((200, {"v": 2}, {}))
    with pytest.raises(protocol.ProtocolError):
        await agent._report(identity())
    fake.answers.append((200, answer(revision=99), {}))
    with pytest.raises(protocol.ProtocolError):
        await agent._report(identity())


async def test_next_in_clamped_with_jitter(agent, fake):
    fake.answers.append((200, answer(next_in=1), {}))
    delay = await agent._report(identity())
    assert protocol.NEXT_IN_RANGE[0] * (1 - mclient.JITTER) <= delay <= protocol.NEXT_IN_RANGE[0] * (1 + mclient.JITTER)
    fake.answers.append((200, answer(next_in="soon"), {}))
    delay = await agent._report(identity())
    assert 60 * (1 - mclient.JITTER) <= delay <= 60 * (1 + mclient.JITTER)


async def test_relocation_kept_only_after_an_answer(agent, fake):
    moving = identity(manager_url_next="https://manager2.example:8443")
    fake.answers.append((500, "error", {}))
    with pytest.raises(mclient._Failed):
        await agent._report(moving)
    assert fake.urls[-1].startswith("https://manager2.example:8443/")
    assert moving.manager_url == "https://manager.example:8443" and moving.manager_url_next == ""
    moving = identity(manager_url_next="https://manager2.example:8443")
    await agent._report(moving)
    assert moving.manager_url == "https://manager2.example:8443" and moving.manager_url_next == ""


async def test_open_session_asked(agent, fake, monkeypatch):
    opened = []
    monkeypatch.setattr(agent.session, "open", lambda ident: opened.append(ident.instance_id))
    await agent._report(identity())
    assert opened == []
    fake.answers.append((200, answer(open_session=True), {}))
    await agent._report(identity())
    assert opened == [identity().instance_id]


def test_same_protocol_file_digest():
    caps = {"agent.ping": 1, "backup.run": 2}
    assert protocol.caps_digest(caps, ["b", "a"]) == protocol.caps_digest(dict(reversed(caps.items())), ["a", "b"])


async def test_presence_report(agent, fake, monkeypatch):
    """Presence only: the mode, facts cut to PRESENCE_FACTS, no stats or
    support; open_session and support_request ignored; presence_interval."""
    opened = []
    monkeypatch.setattr(agent.session, "open", lambda ident: opened.append(ident.instance_id))
    await agent._report(identity())
    monkeypatch.setattr(mclient.policy, "mode", lambda: protocol.MODE_PRESENCE)
    agent.facts.update(machine_id="m" * 32, version="2.46.0")
    agent.facts_changed()
    request = {"id": "r1", "operator": "op", "reason": "x", "kinds": ["ui"], "expires_at": int(time.time()) + 600}
    fake.answers.append((200, answer(open_session=True, support_request=request, next_in="later",
                                     config={"presence_interval": 1200}), {}))
    delay = await agent._report(identity())
    body = fake.reports[-1]
    assert body["mode"] == protocol.MODE_PRESENCE
    assert not {"stats", "stats_history", "stats_detail"} & set(body) and "support" not in body["state"]
    assert body["facts"] == {"hostname": "fw1", "version": "2.46.0"}
    assert opened == [] and agent.support_request is None
    assert 1200 * (1 - mclient.JITTER) <= delay <= 1200 * (1 + mclient.JITTER)
    # Same facts: only the digest of what presence shares
    await agent._report(identity())
    assert "facts" not in fake.reports[-1]

    # Back to managed: everything again
    monkeypatch.setattr(mclient.policy, "mode", lambda: protocol.MODE_MANAGED)
    await agent._report(identity())
    body = fake.reports[-1]
    assert body["mode"] == protocol.MODE_MANAGED and body["facts"]["machine_id"] == "m" * 32
    assert "stats" in body and "stats_history" in body and "support" in body["state"]
