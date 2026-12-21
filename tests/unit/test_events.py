"""Events (2.28.0): rows built and clipped, madmind's events read with a
cursor exactly once, syslog frames, disk/RAM thresholds."""
import asyncio
from datetime import datetime, timezone

import pytest

from core.audit.syslog import format_event_rfc5424
from core.events import service
from core.events.models import EventCursor, EventLog
from core.madmind.client import MOCK_BOOT, MockMadmindClient


def test_build_checks_and_clips():
    with pytest.raises(ValueError):
        service.build("other", "x.y", "m")
    e = service.build("system", "x.y", "line\nbreak\x00", level="nope", obj="o" * 500,
                      data={"k": "v\nw", "n": 3, "none": None})
    assert e.level == "info" and e.message == "line break " and len(e.object) == 200
    assert e.data == {"k": "v w", "n": 3}
    assert e.source == "madmin"


def test_emit_never_raises(monkeypatch):
    sent = []
    from core.audit import writer
    monkeypatch.setattr(writer.event_writer, "submit", sent.append)
    service.emit("bad", "x", "y")            # refused, logged, no exception
    service.system("x.ok", "fine")
    assert [e.kind for e in sent] == ["x.ok"]


class _Result:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class FakeSession:
    """What ingest_once uses of a session: the cursor row, add, commit."""

    def __init__(self):
        self.cursor = None
        self.rows = []
        self.commits = 0

    async def execute(self, stmt):
        return _Result(self.cursor)

    def add(self, row):
        if isinstance(row, EventCursor):
            self.cursor = row

    def add_all(self, rows):
        self.rows.extend(rows)

    async def commit(self):
        self.commits += 1

    async def rollback(self):
        pass


def test_ingest_reads_once(monkeypatch):
    monkeypatch.setattr(service, "_forward", lambda row: None)
    m = MockMadmindClient("/nonexistent")
    m.mock_event("net.link_down", "interface eth1 down", level="warning", obj="eth1", data={"interface": "eth1"})
    m.mock_event("dhcp.lease_new", "lease", category="module", module="dhcp", data={"ip": "192.168.1.10"})
    s = FakeSession()
    assert asyncio.run(service.ingest_once(s, m)) == 2
    assert (s.cursor.boot, s.cursor.seq) == (MOCK_BOOT, 2)
    down, lease = s.rows
    assert (down.category, down.level, down.kind, down.object, down.source) == \
        ("system", "warning", "net.link_down", "eth1", "madmind")
    assert (lease.category, lease.module, lease.data) == ("module", "dhcp", {"ip": "192.168.1.10"})
    assert isinstance(down.timestamp, datetime) and down.timestamp.tzinfo is not None
    # nothing new: nothing stored, the cursor stays
    assert asyncio.run(service.ingest_once(s, m)) == 0 and len(s.rows) == 2 and s.commits == 1
    m.mock_event("madmind.started", "again")
    assert asyncio.run(service.ingest_once(s, m)) == 1 and s.cursor.seq == 3


def test_ingest_counts_lost(monkeypatch):
    monkeypatch.setattr(service, "_forward", lambda row: None)

    class Lossy:
        async def call(self, method, params=None):
            return {"boot": "ab", "events": [], "next": 7, "lost": 5}

    s = FakeSession()
    assert asyncio.run(service.ingest_once(s, Lossy())) == 1
    assert s.rows[0].kind == "events.lost" and s.cursor.lost == 5 and s.cursor.seq == 7


def test_usage_thresholds(monkeypatch):
    seen = []
    monkeypatch.setattr(service, "system", lambda kind, msg, **kw: seen.append(kind))
    monkeypatch.setattr(service, "_usage_high", {})
    for p in (50, 91, 95, 88, 84, 92):
        service.check_usage("disk", p)
    assert seen == ["system.disk_high", "system.disk_normal", "system.disk_high"]


def test_syslog_event_frame():
    frame = format_event_rfc5424(
        facility=16, app_name="madmin", hostname="fw1", timestamp=datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc),
        category="module", level="warning", kind="ipsec.sa_down", module="strongswan", obj="madmin_0123abcd",
        actor=None, client_ip=None, message='tunnel "x"\nclosed',
    ).decode()
    assert frame.startswith("<132>1 2026-12-08T10:00:00.000000Z fw1 madmin - EVENT [")
    assert 'kind="ipsec.sa_down"' in frame and 'module="strongswan"' in frame and "user=" not in frame
    assert "\n" not in frame


def test_version_order():
    assert service._version_key("2.28.0+abc") > service._version_key("2.27.0")
    assert service._version_key("2.10.0") > service._version_key("2.9.9")


def test_event_row_defaults():
    e = EventLog(category="system", kind="k", message="m")
    assert e.data == {} and e.level == "info"
