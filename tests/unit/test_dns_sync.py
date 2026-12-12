"""DNS through madmind (2.23.0): the configuration built from the rows, the
replies read back."""
import asyncio
import uuid
from types import SimpleNamespace as NS

import pytest

from modules.dns import sync


def _settings(**kw):
    base = dict(mode="recursive", listen_interfaces="[]", system_forwarders='["1.1.1.1", "8.8.8.8"]',
                allow_query="localnets", dnssec_validation=False, service_enabled=True)
    base.update(kw)
    return NS(**base)


def _zone(**kw):
    base = dict(id=uuid.uuid4(), name="lab.local", zone_type="master", enabled=True, ttl_default=3600,
                soa_refresh=3600, soa_retry=600, soa_expire=604800, soa_minimum=86400, forward_servers=None)
    base.update(kw)
    return NS(**base)


def _rec(record_type="A", name="www", value="10.0.0.5", **kw):
    base = dict(record_type=record_type, name=name, value=value, ttl=None, priority=None, weight=None, port=None)
    base.update(kw)
    return NS(**base)


def test_options_spec():
    o = sync.options_spec(_settings())
    assert o == {"mode": "recursive", "listen": [], "allow_query": ["localnets"],
                 "forwarders": ["1.1.1.1", "8.8.8.8"], "dnssec_validation": False}
    o = sync.options_spec(_settings(mode="weird", system_forwarders='["1.1.1.1", "x; }"]',
                                    allow_query="any; }; include \"/etc/shadow\""))
    # a bad value never reaches named.conf: the safe default, the good entries only
    assert o["mode"] == "recursive" and o["forwarders"] == ["1.1.1.1"] and o["allow_query"] == ["localnets"]


def test_acl():
    assert sync.acl("localnets; 10.1.2.3/8, !192.168.1.5 any") == ["localnets", "10.0.0.0/8", "!192.168.1.5", "any"]
    assert sync.acl("") == ["localnets"]


def test_listen_addresses(monkeypatch):
    from core.network import service as net

    monkeypatch.setattr(net.network_service, "get_interfaces",
                        lambda: [{"name": "eth1", "ipv4": "192.168.1.1/24"}, {"name": "eth2"}])
    assert sync.listen_addresses('["eth1", "eth2"]') == ["192.168.1.1"]
    assert sync.listen_addresses("[]") == []
    # chosen interfaces with no address never become listen-on { any; }
    assert sync.listen_addresses('["eth2"]') == ["127.0.0.1"]
    assert sync.listen_addresses('["gone0"]') == ["127.0.0.1"]
    assert sync.listen_addresses("not json") == ["127.0.0.1"]

    def broken():
        raise OSError("no psutil")

    monkeypatch.setattr(net.network_service, "get_interfaces", broken)
    assert sync.listen_addresses('["eth1"]') == ["127.0.0.1"]


def test_settings_validators():
    from modules.dns.models import DnsSettingsUpdate

    s = DnsSettingsUpdate(allow_query="192.0.2.7, 198.51.100.0/24 !203.0.113.9 localnets")
    assert s.allow_query == "192.0.2.7/32; 198.51.100.0/24; !203.0.113.9/32; localnets"
    for bad in ["any; }; include \"/etc/shadow\"", "10.0.0.0/33", "x" * 201,
                ", ".join(f"10.0.{i}.0/24" for i in range(20))]:
        with pytest.raises(ValueError):
            DnsSettingsUpdate(allow_query=bad)
    assert DnsSettingsUpdate(listen_interfaces="[]").listen_interfaces == "[]"
    assert DnsSettingsUpdate(listen_interfaces='["eth1", "wg0"]').listen_interfaces == '["eth1", "wg0"]'
    with pytest.raises(ValueError):
        DnsSettingsUpdate(listen_interfaces='["eth1; any"]')
    # fields left out stay unset (a PUT changes only what it sends)
    assert DnsSettingsUpdate(mode="recursive").model_dump(exclude_unset=True) == {"mode": "recursive"}


def test_zone_spec():
    z = sync.zone_spec(_zone(), [
        _rec(),
        _rec("MX", "@", " mail.lab.local. ", priority=5),
        _rec("TXT", "txt", 'v=spf1 "x"'),
        _rec("SRV", "_sip._udp", "pbx.lab.local", port=5060, weight=1, priority=10),
        _rec("A", "bad", "10.0.0.999"),
        _rec("CNAME", "evil", "x\n@ IN NS evil."),
        _rec("TXT", "c1", "a\x85b"),
    ])
    assert z["name"] == "lab.local" and z["kind"] == "master" and z["ttl_default"] == 3600
    assert [r["name"] for r in z["records"]] == ["www", "@", "txt", "_sip._udp"]
    assert z["records"][1] == {"name": "@", "type": "MX", "value": "mail.lab.local", "priority": 5}
    assert z["records"][2]["value"] == 'v=spf1 "x"'
    assert z["records"][3] == {"name": "_sip._udp", "type": "SRV", "value": "pbx.lab.local",
                               "priority": 10, "weight": 1, "port": 5060}


def test_forward_zone_spec():
    z = sync.zone_spec(_zone(name="corp", zone_type="forward", forward_servers='["10.0.0.53", "bad"]'), [])
    assert z["servers"] == ["10.0.0.53"] and "records" not in z
    with pytest.raises(ValueError):
        sync.zone_spec(_zone(name="corp", zone_type="stub", forward_servers="[]"), [])


@pytest.mark.parametrize("kw", [
    dict(name="a..b"), dict(name="-a.b"), dict(name='x"; }; zone "y'), dict(name="a b"),
    dict(zone_type="hint"), dict(ttl_default=-1), dict(soa_expire=2**31),
])
def test_zone_spec_refuses_bad_rows(kw):
    with pytest.raises((ValueError, TypeError)):
        sync.zone_spec(_zone(**kw), [])


def test_message():
    assert sync.message({"changed": []}) == (True, "Configurazione applicata")
    assert sync.message({"error": "named-checkzone: bad"}) == (False, "named-checkzone: bad")
    assert sync.message(None)[0] is False


def test_mock_madmind_dns():
    from core.madmind.client import MockMadmindClient

    m = MockMadmindClient()
    config = {"running": True, "options": sync.options_spec(_settings()), "zones": [sync.zone_spec(_zone(), [_rec()])]}
    r = asyncio.run(m.call("dns_apply", config))
    assert r["started"] and r["changed"]
    assert asyncio.run(m.call("dns_status"))["active"] is True
    r = asyncio.run(m.call("dns_apply", config))
    assert not r["changed"] and not r["reloaded"]
    assert asyncio.run(m.call("dns_apply", {**config, "running": False}))["stopped"]
    assert asyncio.run(m.call("dns_status"))["state"] == "inactive"
