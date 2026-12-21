"""Blocked packets (2.29.0): the log rule put before a drop, madmind's
packets stored once with the cursor, the day partitions."""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from core import partitions
from core.blocked import service
from core.blocked.models import BlockedCursor, BlockedSettings
from core.madmind.client import MOCK_BOOT, MockMadmindClient


@pytest.fixture(autouse=True)
def _store(monkeypatch):
    """Rows written by partitions.store land in the fake session."""
    async def store(session, model, rows):
        session.rows.extend(SimpleNamespace(**r) for r in rows)
    monkeypatch.setattr(partitions, "store", store)


def _ns(row):
    return SimpleNamespace(**row) if row is not None else None


def rule_row(**kw):
    base = dict(id=uuid.uuid4(), table_name="filter", chain="INPUT", action="DROP", log_blocked=True)
    base.update(kw)
    return SimpleNamespace(**base)


def test_applies_only_to_logged_filter_drops():
    assert service.applies(rule_row())
    assert service.applies(rule_row(action="reject"))
    assert not service.applies(rule_row(log_blocked=False))
    assert not service.applies(rule_row(action="ACCEPT"))
    assert not service.applies(rule_row(table_name="nat"))


def test_log_rule_copies_the_match_with_its_own_limit():
    drop = {"iif": "eth0", "proto": "tcp", "dport": ["22"], "limit": {"rate": 1, "per": "minute"},
            "counter": True, "comment": "ID_x", "action": {"type": "drop"}}
    out = service.log_rule("ID_x", drop, BlockedSettings(rate=5, burst=9))
    assert out == {"iif": "eth0", "proto": "tcp", "dport": ["22"], "limit": {"rate": 5, "per": "second", "burst": 9},
                   "action": {"type": "log", "prefix": "MB ID_x ", "group": 1}}
    # the drop itself is not touched
    assert drop["action"] == {"type": "drop"} and drop["counter"] is True
    implicit = service.log_rule("input", None, BlockedSettings(rate=0, burst=10**9))
    assert implicit["limit"] == {"rate": 1, "per": "second", "burst": 100_000}
    assert implicit["action"]["prefix"] == "MB input "


def test_row_of_checks_and_clips():
    now = datetime.now(timezone.utc)
    rid = uuid.uuid4()
    rules = {f"ID_{rid}": (rid, "FORWARD", "REJECT")}
    p = {"rule": f"ID_{rid}", "ts": int(now.timestamp() * 1000), "family": 4, "proto": 6, "src": "10.0.0.2",
         "dst": "192.168.1.1", "sport": 40000, "dport": 22, "tcp_flags": "S", "iif": "wan0", "len": 60}
    r = _ns(service.row_of(p, rules, now))
    assert (r.rule_id, r.chain, r.action, r.src, r.dport, r.tcp_flags, r.length) == \
        (rid, "FORWARD", "REJECT", "10.0.0.2", 22, "S", 60)
    assert abs((r.ts - now).total_seconds()) < 1
    # implicit drop, clock far off, bad port
    r = _ns(service.row_of({"rule": "input", "ts": 1, "src": "1.2.3.4", "dst": "5.6.7.8", "dport": 70000}, {}, now))
    assert (r.chain, r.rule_id, r.ts, r.dport) == ("INPUT", None, now, None)
    # a deleted rule keeps its id
    other = uuid.uuid4()
    assert service.row_of({"rule": f"ID_{other}", "src": "1.1.1.1", "dst": "2.2.2.2"}, {}, now)["rule_id"] == other
    # nothing to store
    assert service.row_of({"rule": "", "src": "1.1.1.1", "dst": "2.2.2.2"}, {}, now) is None
    assert service.row_of({"rule": "input", "src": "\x00\x01", "dst": "2.2.2.2"}, {}, now) is None


class _Result:
    def __init__(self, value=None, rows=()):
        self.value, self.rows = value, list(rows)

    def scalar_one_or_none(self):
        return self.value

    def scalars(self):
        return self

    def all(self):
        return self.rows


class FakeSession:
    def __init__(self):
        self.cursor = None
        self.rows = []
        self.statements = []
        self.commits = 0

    async def execute(self, stmt, params=None):
        text = str(stmt)
        self.statements.append(text)
        if "fw_blocked_cursor" in text:
            return _Result(self.cursor)
        return _Result()

    def add(self, row):
        if isinstance(row, BlockedCursor):
            self.cursor = row

    def add_all(self, rows):
        self.rows.extend(rows)

    async def commit(self):
        self.commits += 1

    async def rollback(self):
        pass


def test_ingest_reads_once_into_the_hour_partition():
    partitions.forget()
    m = MockMadmindClient("/nonexistent")
    m.mock_blocked("input", "203.0.113.9", "198.51.100.1", dport=23, iif="wan0", tcp_flags="S")
    m.mock_blocked(f"ID_{uuid.uuid4()}", "203.0.113.10", "10.0.0.5", proto=17, dport=53)
    s = FakeSession()
    assert asyncio.run(service.ingest_once(s, m)) == 2
    assert (s.cursor.boot, s.cursor.seq) == (MOCK_BOOT, 2)
    creates = [x for x in s.statements if "PARTITION OF" in x]
    assert len(creates) == 1 and service.partition_name(s.rows[0].ts) in creates[0]
    assert [r.src for r in s.rows] == ["203.0.113.9", "203.0.113.10"]
    # nothing new: nothing stored, no partition statement again
    assert asyncio.run(service.ingest_once(s, m)) == 0 and s.commits == 1
    m.mock_blocked("forward", "203.0.113.11", "10.0.0.6")
    assert asyncio.run(service.ingest_once(s, m)) == 1 and s.cursor.seq == 3
    assert len([x for x in s.statements if "PARTITION OF" in x]) == 1


def test_partition_names_and_spans():
    at = datetime(2026, 12, 8, 14, 37, tzinfo=timezone.utc)
    assert service.partition_name(at) == "fw_blocked_log_2026120814"
    assert partitions.span_of("fw_blocked_log", "fw_blocked_log_2026120814") == (
        at.replace(minute=0), at.replace(minute=0) + timedelta(hours=1))
    # a 2.29.0 day partition
    day = datetime(2026, 12, 8, tzinfo=timezone.utc)
    assert partitions.span_of("fw_blocked_log", "fw_blocked_log_20261208") == (day, day + timedelta(days=1))
    assert partitions.span_of("fw_blocked_log", "fw_blocked_log_default") is None
    assert partitions.span_of("fw_blocked_log", "fw_traffic_log_2026120814") is None


def test_an_hour_inside_a_day_partition_gets_none():
    class S(FakeSession):
        async def execute(self, stmt, params=None):
            self.statements.append(str(stmt))
            if "pg_inherits" in str(stmt):
                return _Result(rows=[partitions.name("fw_blocked_log", datetime.now(timezone.utc))[:-2]])
            return _Result()
    partitions.forget()
    s = S()
    asyncio.run(partitions.ensure(s, "fw_blocked_log", [datetime.now(timezone.utc)]))
    assert not [x for x in s.statements if "PARTITION OF" in x]
    partitions.forget()
