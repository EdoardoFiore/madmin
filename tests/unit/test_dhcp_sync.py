"""DHCP through madmind (2.24.0): Kea's configuration built from the rows,
options checked as Kea reads them, leases read back."""
import asyncio
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace as NS

import pytest

from modules.dhcp import sync
from modules.dhcp.models import DhcpOptionCreate, check_option


def _subnet(**kw):
    base = dict(id=uuid.uuid4(), name="LAN", network="192.168.50.0/24", range_start="192.168.50.100",
                range_end="192.168.50.200", gateway="192.168.50.1", dns_servers="1.1.1.1, 8.8.8.8",
                domain_name="lab.local", interface="ens19", lease_time=86400, max_lease_time=172800,
                enabled=True, managed=False, created_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    base.update(kw)
    return NS(**base)


def _host(mac="AA:BB:CC:DD:EE:01", ip="192.168.50.10", hostname="printer"):
    return NS(mac_address=mac, ip_address=ip, hostname=hostname)


def _opt(name, value, subnet_id=None):
    return NS(option_name=name, option_value=value, subnet_id=subnet_id)


@pytest.mark.parametrize("name,value,out", [
    ("ntp-servers", "10.0.0.1 10.0.0.2", "10.0.0.1, 10.0.0.2"),
    ("tftp-server-name", '"tftp.lab"', "tftp.lab"),
    ("ip-forwarding", "False", "false"),
    ("domain-search", "a.lab,  b.lab", "a.lab, b.lab"),
    ("classless-static-route", "10.1.0.0/16  -  10.0.0.1", "10.1.0.0/16 - 10.0.0.1"),
    ("time-offset", "-3600", "-3600"),
    ("boot-file-name", "a,b", "a,b"),
    ("static-routes", "10.1.0.0, 10.0.0.1", "10.1.0.0, 10.0.0.1"),
])
def test_check_option(name, value, out):
    assert check_option(name, value) == out


@pytest.mark.parametrize("name,value", [
    ("ntp-servers", "pool.ntp.org"), ("unknown-option", "1"), ("default-ip-ttl", "300"),
    ("boot-file-name", "a\\b"), ("static-routes", "10.0.0.1"), ("domain-name", "x\x85y"),
    ("subnet-mask", "255.255.255.0"), ("ntp-servers", '""'), ("domain-search", "a b.lab"),
])
def test_check_option_refuses(name, value):
    with pytest.raises(ValueError):
        check_option(name, value)


def test_option_schema_normalises():
    assert DhcpOptionCreate(option_name="ntp-servers", option_value="10.0.0.1 10.0.0.2").option_value == \
        "10.0.0.1, 10.0.0.2"


def test_kea_ids_stable():
    a, b = _subnet(), _subnet(created_at=datetime(2026, 2, 1, tzinfo=timezone.utc))
    ids = sync.kea_ids([a, b])
    assert ids == sync.kea_ids([b, a]) and len(set(ids.values())) == 2
    assert sync.kea_ids([a])[a.id] == ids[a.id]
    assert all(1 <= n <= 4_294_967_294 for n in ids.values())
    # same leading bits: the later one moves on
    c = _subnet(id=uuid.UUID(a.id.hex[:8] + "0" * 24), created_at=datetime(2026, 3, 1, tzinfo=timezone.utc))
    ids = sync.kea_ids([a, c])
    assert ids[c.id] == ids[a.id] % 4_294_967_293 + 1


def test_subnet_spec():
    s = _subnet()
    spec = sync.subnet_spec(s, 7, [
        _host(),
        _host("aa:bb:cc:dd:ee:02", "192.168.50.11", "pc_1"),
        _host("aa:bb:cc:dd:ee:01", "192.168.50.12", "dup-mac"),
        _host("aa:bb:cc:dd:ee:03", "10.0.0.1", "outside"),
        _host("aa:bb:cc:dd:ee:04", "192.168.50.13", "bad name;"),
    ], [_opt("ntp-servers", "192.168.50.1"), _opt("routers", "192.168.50.2"), _opt("ntp-servers", "1.2.3.4"),
        _opt("bogus", "x")])
    assert spec == {
        "id": 7, "network": "192.168.50.0", "prefix_len": 24, "interface": "ens19",
        "pool_start": "192.168.50.100", "pool_end": "192.168.50.200", "routers": ["192.168.50.1"],
        "dns_servers": ["1.1.1.1", "8.8.8.8"], "domain_name": "lab.local",
        "valid_lifetime": 86400, "max_valid_lifetime": 172800,
        # routers is the subnet's own, ntp-servers set twice, bogus unknown
        "options": [{"name": "ntp-servers", "data": "192.168.50.1"}],
        "reservations": [
            {"hw_address": "aa:bb:cc:dd:ee:01", "ip": "192.168.50.10", "hostname": "printer"},
            {"hw_address": "aa:bb:cc:dd:ee:02", "ip": "192.168.50.11", "hostname": "pc_1"},
        ],
    }
    # dhcpd took a max lease time below the lease time; Kea does not
    spec = sync.subnet_spec(_subnet(lease_time=7200, max_lease_time=3600, domain_name=None, dns_servers=""), 7, [], [])
    assert spec["max_valid_lifetime"] == 7200 and "domain_name" not in spec and spec["dns_servers"] == []


@pytest.mark.parametrize("kw", [
    dict(network="10.0.0.0/31"), dict(network="10.0.0.0/4"), dict(network="nope"),
    dict(interface="eth0; x"), dict(interface=".."), dict(range_start="192.168.51.1"),
    dict(range_start="192.168.50.201"), dict(lease_time=10), dict(domain_name="a b"),
    dict(dns_servers="1.1.1.1, x"),
])
def test_subnet_spec_refuses_bad_rows(kw):
    with pytest.raises((ValueError, TypeError)):
        sync.subnet_spec(_subnet(**kw), 7, [], [])


def test_lease_info():
    now = 1_800_000_000
    lease = {"ip": "192.168.50.101", "hw_address": "aa:bb:cc:dd:ee:02", "hostname": "pc", "subnet_id": 7,
             "cltt": now - 100, "valid_lifetime": 3600, "state": 0}
    info = sync.lease_info(lease, now)
    assert info["state"] == "active" and info["mac_address"] == "aa:bb:cc:dd:ee:02"
    assert info["starts"] == datetime.fromtimestamp(now - 100, timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
    assert sync.lease_info({**lease, "cltt": now - 7200}, now)["state"] == "expired"
    assert sync.lease_info({**lease, "state": 1}, now)["state"] == "declined"
    assert sync.lease_info({**lease, "hostname": ""}, now)["hostname"] is None
    assert [x["ip_address"] for x in sync.in_network([info], "192.168.50.0/24")] == ["192.168.50.101"]
    assert sync.in_network([info], "10.0.0.0/8") == []


def test_message():
    assert sync.message({"changed": True}) == (True, "Configurazione applicata")
    assert sync.message({"error": "Kea refused"}) == (False, "Kea refused")
    assert sync.message(None)[0] is False


def test_mock_madmind_dhcp():
    from core.madmind.client import MockMadmindClient

    m = MockMadmindClient()
    config = {"running": True, "subnets": [sync.subnet_spec(_subnet(), 7, [_host()], [])], "options": []}
    r = asyncio.run(m.call("dhcp_apply", config))
    assert r["started"] and r["changed"]
    assert asyncio.run(m.call("dhcp_status"))["active"] is True
    r = asyncio.run(m.call("dhcp_apply", config))
    assert not r["changed"] and not r["reloaded"]
    assert asyncio.run(m.call("dhcp_apply", {**config, "running": False}))["stopped"]
    assert asyncio.run(m.call("dhcp_leases")) == {"leases": []}


def test_interfaces_mark_the_default_route(monkeypatch):
    """The subnet's interface choice leaves out the WAN by the default route,
    not by the name eth0 (2.54.0): the endpoint marks it as /api/network does."""
    from modules.dhcp import router

    monkeypatch.setattr(router.NetworkService, "get_interfaces",
                        staticmethod(lambda: [{"name": "ens18"}, {"name": "eth0"}, {"name": "ens19"}]))
    monkeypatch.setattr(router, "get_default_interface", lambda: "ens18")
    out = asyncio.run(router.get_interfaces(_user=None))["interfaces"]
    assert {i["name"]: i["default_route"] for i in out} == {"ens18": True, "eth0": False, "ens19": False}

    monkeypatch.setattr(router, "get_default_interface", lambda: None)
    out = asyncio.run(router.get_interfaces(_user=None))["interfaces"]
    assert not any(i["default_route"] for i in out)
