"""Issue #9: the desired state of DNS and WireGuard restored at startup
(on_startup hooks), against madmind's mock and a session that returns rows
from memory: enabled services come back, disabled ones stay down, a second
start changes nothing, a missing interface never widens DNS listening, and
a madmind that refuses or does not answer is logged without raising. No
host systemd, firewall or service is touched (a VM reboot smoke test is in
tests/README.md)."""
import asyncio
import logging
import uuid
from types import SimpleNamespace as NS

import pytest

from core.madmind.client import MadmindError, MockMadmindClient, mock_seal

KEY2 = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28="


class _Result:
    def __init__(self, rows):
        self.rows = list(rows)

    def scalars(self):
        return self

    def all(self):
        return list(self.rows)

    def first(self):
        return self.rows[0] if self.rows else None

    def scalar_one_or_none(self):
        return self.first()


class FakeSession:
    """Rows by model class; filters are not evaluated (the caller gives only
    the rows a query would return). Records commits and rollbacks."""

    def __init__(self, rows):
        self.rows = rows
        self.commits = 0
        self.rollbacks = 0

    async def execute(self, stmt):
        entity = stmt.column_descriptions[0]["entity"]
        return _Result(self.rows.get(entity, []))

    async def commit(self):
        self.commits += 1

    async def rollback(self):
        self.rollbacks += 1

    def add(self, _row):
        pass


def _run(coro):
    return asyncio.run(coro)


# --- DNS ------------------------------------------------------------------------

def _dns_rows(**settings):
    from modules.dns.models import DnsRecord, DnsSettings, DnsZone

    base = dict(mode="recursive", listen_interfaces="[]", system_forwarders='["192.0.2.53"]',
                allow_query="localnets", dnssec_validation=False, service_enabled=True)
    base.update(settings)
    zone = NS(id=uuid.uuid4(), name="example.test", zone_type="master", enabled=True, ttl_default=3600,
              soa_refresh=3600, soa_retry=600, soa_expire=604800, soa_minimum=86400, forward_servers=None,
              soa_mname=None, soa_rname=None, nameservers=None)
    record = NS(zone_id=zone.id, record_type="A", name="www", value="192.0.2.10", ttl=None, priority=None,
                weight=None, port=None)
    return {DnsSettings: [NS(**base)], DnsZone: [zone], DnsRecord: [record]}


@pytest.fixture
def dns_madmind(monkeypatch):
    from modules.dns import sync

    mock = MockMadmindClient("/nonexistent")
    monkeypatch.setattr(sync, "get_client", lambda: mock)
    return mock


def _dns_startup(session):
    from modules.dns.hooks import on_startup
    _run(on_startup.run(session))


def test_dns_enabled_restored_once(dns_madmind):
    rows = _dns_rows()
    session = FakeSession(rows)
    _dns_startup(session)
    assert dns_madmind.dns_up and dns_madmind.dns["running"] is True
    assert [z["name"] for z in dns_madmind.dns["zones"]] == ["example.test"]
    first = dict(dns_madmind.dns)
    # a second start (restart of the backend): the same set, nothing changes
    from modules.dns import sync
    reply = _run(sync.apply(session))
    assert reply["changed"] == [] and not reply["started"] and not reply["restarted"]
    _dns_startup(session)
    assert dns_madmind.dns == first and dns_madmind.dns_up


def test_dns_disabled_stays_down(dns_madmind):
    _dns_startup(FakeSession(_dns_rows(service_enabled=False)))
    assert dns_madmind.dns["running"] is False and not dns_madmind.dns_up


def test_dns_missing_interface_never_listens_everywhere(dns_madmind):
    _dns_startup(FakeSession(_dns_rows(listen_interfaces='["gone0"]')))
    options = dns_madmind.dns["options"]
    # by name: madmind listens on 127.0.0.1 only while gone0 has no address
    assert options["listen"] == [] and options["listen_interfaces"] == ["gone0"]
    _dns_startup(FakeSession(_dns_rows(listen_interfaces="not json")))
    assert dns_madmind.dns["options"]["listen"] == ["127.0.0.1"]
    assert dns_madmind.dns["options"]["listen_interfaces"] == []


def test_dns_madmind_failure_is_logged(dns_madmind, monkeypatch, caplog):
    async def refuse(method, params=None, timeout=None):
        raise MadmindError("unavailable", "madmind is not running")

    monkeypatch.setattr(dns_madmind, "call", refuse)
    with caplog.at_level(logging.ERROR, logger="hook_on_startup"):
        _dns_startup(FakeSession(_dns_rows()))
    assert "not sent to madmind" in caplog.text


def test_dns_rows_unchanged_by_startup(dns_madmind):
    rows = _dns_rows()
    before = {k: [vars(r).copy() for r in v] for k, v in rows.items()}
    session = FakeSession(rows)
    _dns_startup(session)
    _dns_startup(session)
    assert {k: [vars(r) for r in v] for k, v in rows.items()} == before
    assert session.commits == 0


# --- WireGuard ------------------------------------------------------------------

def _wg_instance(name, enabled, subnet):
    return NS(id=name, name=name, interface=name, enabled=enabled, direction="server", port=51820,
              subnet=subnet, private_key=mock_seal("wg_private", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="),
              status="unknown")


@pytest.fixture
def wg_madmind(monkeypatch):
    from modules.wireguard import sync

    mock = MockMadmindClient("/nonexistent")
    monkeypatch.setattr(sync, "get_client", lambda: mock)

    async def nothing(*_a, **_k):
        return 0

    for name in ("migrate_from_wg_quick", "settle_nat_lan", "seal_existing"):
        monkeypatch.setattr(sync, name, nothing)
    return mock


def _wg_rows():
    from modules.wireguard.models import WgClient, WgInstance

    return {WgInstance: [_wg_instance("wg_on", True, "10.8.0.0/24"), _wg_instance("wg_off", False, "10.9.0.0/24")],
            WgClient: []}


def _wg_startup(session):
    from modules.wireguard.hooks import on_startup
    _run(on_startup.run(session))


def test_wireguard_enabled_up_disabled_down(wg_madmind):
    from modules.wireguard.models import WgInstance

    rows = _wg_rows()
    session = FakeSession(rows)
    _wg_startup(session)
    assert list(wg_madmind.wg) == ["wg_on"]
    status = {i.id: i.status for i in rows[WgInstance]}
    assert status == {"wg_on": "running", "wg_off": "stopped"}
    # a second start: no interface made again, the same status
    from modules.wireguard import sync
    reply = _run(sync.apply(session))
    assert reply["created"] == [] and reply["updated"] == [] and reply["removed"] == []
    _wg_startup(session)
    assert list(wg_madmind.wg) == ["wg_on"] and {i.id: i.status for i in rows[WgInstance]} == status


def test_wireguard_madmind_failure_is_logged(wg_madmind, monkeypatch, caplog):
    from modules.wireguard.models import WgInstance

    async def refuse(method, params=None, timeout=None):
        raise MadmindError("unavailable", "madmind is not running")

    monkeypatch.setattr(wg_madmind, "call", refuse)
    rows = _wg_rows()
    session = FakeSession(rows)
    with caplog.at_level(logging.ERROR, logger="hook_on_startup"):
        _wg_startup(session)
    assert "did not take the interfaces" in caplog.text
    assert {i.status for i in rows[WgInstance]} == {"unknown"} and session.commits == 0
