"""Traffic log (2.30.0): the ct mark rule put before a logging accept,
traffic ids given once, madmind's records stored once with the cursor."""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from core import partitions
from core.madmind.client import MOCK_BOOT, MockMadmindClient
from core.traffic import service
from core.traffic.models import TrafficCursor


@pytest.fixture(autouse=True)
def _store(monkeypatch):
    """Rows written by partitions.store land in the fake session."""
    async def store(session, model, rows):
        session.rows.extend(SimpleNamespace(**r) for r in rows)
    monkeypatch.setattr(partitions, "store", store)


def _ns(row):
    return SimpleNamespace(**row) if row is not None else None


def rule_row(**kw):
    base = dict(id=uuid.uuid4(), table_name="filter", chain="FORWARD", action="ACCEPT", log_traffic=True,
                traffic_id=7, created_at=datetime.now(timezone.utc))
    base.update(kw)
    return SimpleNamespace(**base)


def test_applies():
    assert service.applies(rule_row())
    assert service.applies(rule_row(table_name="nat", chain="PREROUTING", action="DNAT"))
    assert not service.applies(rule_row(traffic_id=None)), "no id yet: nothing to mark with"
    assert not service.applies(rule_row(log_traffic=False))
    assert not service.applies(rule_row(action="DROP"))
    assert not service.applies(rule_row(table_name="nat", action="MASQUERADE"))


def test_mark_rule_keeps_the_match():
    accept = {"iif": "lan0", "oif": "wan0", "proto": "tcp", "dport": ["443"], "counter": True, "comment": "ID_x",
              "action": {"type": "accept"}}
    out = service.mark_rule(7, accept)
    assert out == {"iif": "lan0", "oif": "wan0", "proto": "tcp", "dport": ["443"],
                   "action": {"type": "set_ct_mark", "value": 7, "mask": 0xFFFF}}
    assert accept["action"] == {"type": "accept"}
    # never touches the policy NAT bits
    assert service.mark_rule(0x12345, {})["action"]["value"] == 0x2345


class _Scalars:
    def __init__(self, rows):
        self.rows = rows

    def all(self):
        return self.rows


class _Result:
    def __init__(self, value=None, rows=()):
        self.value, self.rows = value, list(rows)

    def scalar_one_or_none(self):
        return self.value

    def scalars(self):
        return _Scalars(self.rows)

    def all(self):
        return self.rows


def test_ensure_traffic_ids_go_forward_and_wrap(monkeypatch):
    from core.traffic.models import TrafficSettings
    t0 = datetime.now(timezone.utc)
    old = rule_row(traffic_id=1)
    a = rule_row(traffic_id=None, created_at=t0)
    b = rule_row(traffic_id=None, created_at=t0 + timedelta(seconds=1))
    settings = TrafficSettings(last_traffic_id=2)

    async def get_settings(session):
        return settings

    monkeypatch.setattr(service, "get_settings", get_settings)

    class S:
        def __init__(self, rows, used):
            self.results = [rows, used]

        async def execute(self, stmt):
            return _Result(rows=self.results.pop(0))

        def add(self, row):
            pass

        async def flush(self):
            pass

    # id 2 was given last (its rule deleted since): not given again yet
    assert asyncio.run(service.ensure_traffic_ids(S([old, a, b], [1, 3]))) == 2
    assert (a.traffic_id, b.traffic_id, old.traffic_id) == (4, 5, 1)
    assert settings.last_traffic_id == 5
    # past 65535 it starts again from the lowest free
    settings.last_traffic_id = 65535
    c = rule_row(traffic_id=None)
    assert asyncio.run(service.ensure_traffic_ids(S([old, c], [1]))) == 1 and c.traffic_id == 2


def test_row_of():
    now = datetime.now(timezone.utc)
    rid = uuid.uuid4()
    end = int(now.timestamp() * 1000)
    rec = {"rule": 7, "start": end - 5500, "end": end, "proto": 6, "src": "10.77.1.2", "dst": "10.77.2.2",
           "sport": 40000, "dport": 18081, "snat": "10.77.2.1", "snat_port": 50000, "packets_out": 6,
           "bytes_out": 400, "packets_in": 5, "bytes_in": 900, "replied": True}
    r = _ns(service.row_of(rec, {7: rid}, now))
    assert (r.rule_id, r.traffic_id, r.src, r.snat, r.snat_port, r.bytes_in, r.duration_ms) == \
        (rid, 7, "10.77.1.2", "10.77.2.1", 50000, 900, 5500)
    assert r.replied and not r.offloaded
    # a rule since deleted, no start, end far off, absurd counters
    r = _ns(service.row_of({"rule": 9, "end": 1, "src": "1.1.1.1", "dst": "2.2.2.2", "bytes_in": -1}, {}, now))
    assert (r.rule_id, r.start, r.duration_ms, r.ts, r.bytes_in) == (None, None, None, now, None)
    assert service.row_of({"rule": 0, "src": "1.1.1.1", "dst": "2.2.2.2"}, {}, now) is None
    assert service.row_of({"rule": 70000, "src": "1.1.1.1", "dst": "2.2.2.2"}, {}, now) is None


class FakeSession:
    def __init__(self):
        self.cursor = None
        self.rows = []
        self.statements = []
        self.commits = 0

    async def execute(self, stmt, params=None):
        text = str(stmt)
        self.statements.append(text)
        if "fw_traffic_cursor" in text:
            return _Result(self.cursor)
        return _Result()

    def add(self, row):
        if isinstance(row, TrafficCursor):
            self.cursor = row

    def add_all(self, rows):
        self.rows.extend(rows)

    async def commit(self):
        self.commits += 1

    async def rollback(self):
        pass


def test_ingest_reads_once():
    partitions.forget()
    m = MockMadmindClient("/nonexistent")
    m.mock_traffic(3, "10.0.0.2", "1.1.1.1", dport=443, snat="203.0.113.1", bytes_out=500, bytes_in=7000)
    m.mock_traffic(4, "203.0.113.9", "203.0.113.1", dport=8443, dnat="10.0.0.5")
    s = FakeSession()
    assert asyncio.run(service.ingest_once(s, m)) == 2
    assert (s.cursor.boot, s.cursor.seq, s.cursor.accounting, s.cursor.timestamps) == (MOCK_BOOT, 2, True, True)
    assert [(r.traffic_id, r.snat, r.dnat) for r in s.rows] == [(3, "203.0.113.1", None), (4, None, "10.0.0.5")]
    assert len([x for x in s.statements if "PARTITION OF" in x]) == 1
    assert asyncio.run(service.ingest_once(s, m)) == 0 and s.commits == 1


class _DropSession:
    def __init__(self):
        self.dropped = []

    async def execute(self, stmt, params=None):
        text = str(stmt)
        if text.startswith("DROP TABLE"):
            self.dropped.append(text.split('"')[1])
        return _Result()


def test_size_cap_drops_the_oldest_hours_first_today_included(monkeypatch):
    now = partitions.slot(datetime.now(timezone.utc))
    hour = lambda n: now - timedelta(hours=n)  # noqa: E731
    parts = [
        (partitions.name("fw_traffic_log", hour(0)), "fw_traffic_log", hour(0), 400),
        (partitions.name("fw_traffic_log", hour(1)), "fw_traffic_log", hour(1), 300),
        (partitions.name("fw_blocked_log", hour(1)), "fw_blocked_log", hour(1), 50),
        (partitions.name("fw_traffic_log", hour(2)), "fw_traffic_log", hour(2), 300),
        ("fw_blocked_log_20200101", "fw_blocked_log", datetime(2020, 1, 1, tzinfo=timezone.utc), 100),
    ]

    async def sizes(session, tables):
        return list(parts)

    monkeypatch.setattr(partitions, "sizes", sizes)
    s = _DropSession()
    # 1150 B, cap 800: the old day (100) then hour 2 (300) go, 750 left
    assert asyncio.run(partitions.enforce_cap(s, 800)) == (2, 400, 750)
    assert s.dropped == [parts[4][0], parts[3][0]]
    # a cap under the current hour's size: that one goes too, logging goes on
    s = _DropSession()
    assert asyncio.run(partitions.enforce_cap(s, 100)) == (5, 1150, 0)
    assert s.dropped[-1] == parts[0][0]
    assert asyncio.run(partitions.enforce_cap(_DropSession(), 10_000)) == (0, 0, 1150)


def test_max_bytes_bounds():
    from core.traffic.models import TrafficSettings
    assert service.max_bytes(TrafficSettings(max_size_gb=3)) == 3 << 30
    assert service.max_bytes(TrafficSettings(max_size_gb=0.001)) == int(0.1 * (1 << 30))


def test_expire_logs_turns_off_the_rules_past_their_end(monkeypatch):
    from core.events import service as events
    from core.firewall import orchestrator
    rule = rule_row(traffic_id=3, log_traffic=True, comment="lan out",
                    log_traffic_until=datetime.now(timezone.utc) - timedelta(minutes=1))
    applied, emitted = [], []

    async def apply_rules(session):
        applied.append(session)

    monkeypatch.setattr(orchestrator.firewall_orchestrator, "apply_rules", apply_rules)
    monkeypatch.setattr(events, "system", lambda kind, *a, **k: emitted.append((kind, k.get("data"))))

    class S:
        def __init__(self, rows):
            self.rows, self.commits = rows, 0

        async def execute(self, stmt):
            return _Result(rows=self.rows)

        def add(self, row):
            pass

        async def flush(self):
            pass

        async def commit(self):
            self.commits += 1

    s = S([rule])
    assert asyncio.run(service.expire_logs(s)) == 1
    assert (rule.log_traffic, rule.log_traffic_until) == (False, None)
    assert applied == [s] and s.commits == 1
    assert emitted == [("firewall.traffic_log_expired", {"rule": "lan out"})]
    # nothing due: no apply
    assert asyncio.run(service.expire_logs(S([]))) == 0 and len(applied) == 1


def test_log_until_from_hours():
    from core.firewall.orchestrator import _log_until
    assert _log_until({}) is None and _log_until({"log_traffic_hours": None}) is None
    end = _log_until({"log_traffic_hours": 8})
    left = end - datetime.now(timezone.utc)
    assert timedelta(hours=7, minutes=59) < left <= timedelta(hours=8)
