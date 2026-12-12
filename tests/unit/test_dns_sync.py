"""DNS through madmind (2.23.0): the configuration built from the rows, the
replies read back."""
import asyncio
import json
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
                soa_refresh=3600, soa_retry=600, soa_expire=604800, soa_minimum=86400, forward_servers=None,
                soa_mname=None, soa_rname=None, nameservers=None)
    base.update(kw)
    return NS(**base)


def _rec(record_type="A", name="www", value="10.0.0.5", **kw):
    base = dict(record_type=record_type, name=name, value=value, ttl=None, priority=None, weight=None, port=None)
    base.update(kw)
    return NS(**base)


def test_options_spec():
    o = sync.options_spec(_settings())
    assert o == {"mode": "recursive", "listen": [], "listen_interfaces": [], "allow_query": ["localnets"],
                 "forwarders": ["1.1.1.1", "8.8.8.8"], "dnssec_validation": False}
    o = sync.options_spec(_settings(mode="weird", system_forwarders='["1.1.1.1", "x; }"]',
                                    allow_query="any; }; include \"/etc/shadow\""))
    # a bad value never reaches named.conf: the safe default, the good entries only
    assert o["mode"] == "recursive" and o["forwarders"] == ["1.1.1.1"] and o["allow_query"] == ["localnets"]


def test_acl():
    assert sync.acl("localnets; 10.1.2.3/8, !192.168.1.5 any") == ["localnets", "10.0.0.0/8", "!192.168.1.5", "any"]
    assert sync.acl("") == ["localnets"]


def test_listen_spec():
    # by name: madmind reads the addresses and follows them (wg0, tun0 too)
    assert sync.listen_spec('["eth1", "wg0", "eth1"]') == ([], ["eth1", "wg0"])
    assert sync.listen_spec("[]") == ([], [])
    assert sync.listen_spec(None) == ([], [])
    # never widened to every address by a bad stored value
    assert sync.listen_spec("not json") == (["127.0.0.1"], [])
    assert sync.listen_spec('["eth+", "a; b"]') == (["127.0.0.1"], [])
    assert sync.listen_spec('["eth+", "eth1"]') == ([], ["eth1"])


def test_firewall_follows_the_listener():
    """Port 53 opens where named listens, not on every interface (2.40.0)."""
    from modules.dns.hooks.firewall_ir import rules_for

    every = rules_for([], [])
    assert len(every) == 2 and all("iif" not in r for r in every)
    chosen = rules_for([], ["eth1", "wg0"])
    assert sorted({r["iif"] for r in chosen}) == ["eth1", "wg0"] and len(chosen) == 4
    assert {r["dport"] == every[0]["dport"] for r in chosen} == {True}
    assert rules_for(["127.0.0.1"], []) == []


def test_dns_interfaces_include_tunnels(monkeypatch):
    """The DNS page lists wg/tun interfaces; the other callers keep the
    physical inventory (issue #6)."""
    from types import SimpleNamespace as S

    from core.network import service as net

    fam = lambda n: S(name=n)  # noqa: E731
    addrs = {
        "lo": [S(family=fam("AF_INET"), address="127.0.0.1", netmask="255.0.0.0")],
        "eth0": [S(family=fam("AF_INET"), address="192.0.2.1", netmask="255.255.255.0")],
        "wg0": [S(family=fam("AF_INET"), address="10.8.0.1", netmask="255.255.255.0")],
    }
    monkeypatch.setattr(net.psutil, "net_if_addrs", lambda: addrs)
    monkeypatch.setattr(net.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(net.psutil, "net_io_counters", lambda pernic=True: {})
    names = lambda **kw: [i["name"] for i in net.NetworkService.get_interfaces(**kw)]  # noqa: E731
    assert names() == ["eth0"]
    assert names(include_virtual=True) == ["eth0", "wg0"]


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


def test_zone_authority_validators():
    """SOA MNAME/RNAME and name servers of a master zone (issue #7)."""
    from modules.dns.models import DnsZoneUpdate

    z = DnsZoneUpdate(soa_mname="ns1.example.test.", soa_rname="hostmaster@example.test",
                      nameservers='[{"name": "ns1.example.test.", "ipv4": "192.0.2.53", "ipv6": "2001:db8::53"},'
                                  ' {"name": "ns.example.net"}]')
    assert z.soa_mname == "ns1.example.test" and z.soa_rname == "hostmaster.example.test"
    assert json.loads(z.nameservers) == [
        {"name": "ns1.example.test", "ipv4": "192.0.2.53", "ipv6": "2001:db8::53"}, {"name": "ns.example.net"}]
    assert DnsZoneUpdate(nameservers="[]").nameservers is None
    assert DnsZoneUpdate(soa_rname="").soa_rname is None
    for bad in [dict(soa_rname="host.master@example.test"), dict(soa_mname="ns1;example"),
                dict(nameservers='[{"name": "a.example.test"}, {"name": "A.example.test."}]'),
                dict(nameservers='[{"name": "a.example.test", "ipv4": "2001:db8::1"}]'),
                dict(nameservers='[{"name": "a.example.test", "ttl": 1}]'),
                dict(nameservers=json.dumps([{"name": f"ns{i}.example.test"} for i in range(14)]))]:
        with pytest.raises(ValueError):
            DnsZoneUpdate(**bad)


def test_authority_problem():
    from modules.dns.models import authority_problem

    inside = json.dumps([{"name": "ns1.example.test", "ipv4": "192.0.2.53"}])
    assert authority_problem("example.test", "master", None, None, inside, []) is None
    # glue outside the zone, an inside name without an address
    assert authority_problem("example.test", "master", None, None,
                             json.dumps([{"name": "ns.example.net", "ipv4": "192.0.2.1"}]), [])
    bare = json.dumps([{"name": "ns1.example.test"}])
    assert authority_problem("example.test", "master", None, None, bare, [])
    assert authority_problem("example.test", "master", None, None, bare, [_rec("A", "ns1", "192.0.2.53")]) is None
    assert authority_problem("example.test", "master", None, None, bare,
                             [_rec("A", "ns1.example.test.", "192.0.2.53")]) is None
    assert authority_problem("example.test", "forward", "ns1.example.test", None, None, [])
    assert authority_problem("example.test", "forward", None, None, None, []) is None


def test_zone_spec_authority():
    """Stored as configured; absent means madmind's default (the file zones
    had before 2.40.0); glue outside the zone never sent (issue #8)."""
    plain = sync.zone_spec(_zone(), [])
    assert "nameservers" not in plain and "soa_mname" not in plain and "soa_rname" not in plain
    z = sync.zone_spec(_zone(name="example.test", soa_mname="ns1.example.test.", soa_rname="hostmaster.example.test",
                             nameservers=json.dumps([{"name": "ns1.example.test", "ipv4": "192.0.2.53"},
                                                     {"name": "ns.example.net", "ipv4": "198.51.100.1"},
                                                     {"name": "bad name"}])), [])
    assert z["soa_mname"] == "ns1.example.test" and z["soa_rname"] == "hostmaster.example.test"
    assert z["nameservers"] == [{"name": "ns1.example.test", "ipv4": "192.0.2.53"}, {"name": "ns.example.net"}]
    rev = sync.zone_spec(_zone(name="2.0.192.in-addr.arpa"), [_rec("PTR", "10", "host.example.test")])
    assert rev["records"][0]["type"] == "PTR" and "nameservers" not in rev
