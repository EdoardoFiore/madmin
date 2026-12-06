"""2.7.0 firewall surface: managed chains, INPUT built-ins, pre-2.7.0 detection."""
from types import SimpleNamespace

from core.firewall import flowmatch, iptables, surface


def test_managed_chains():
    assert surface.is_managed("filter", "INPUT")
    assert surface.is_managed("filter", "FORWARD")
    assert surface.is_managed("filter", "GW_EXCEPTIONS")
    assert surface.is_managed("nat", "PREROUTING")
    assert surface.is_managed("nat", "POSTROUTING")
    for table, chain in (("filter", "OUTPUT"), ("nat", "OUTPUT"), ("mangle", "PREROUTING"),
                         ("raw", "PREROUTING"), ("bogus", "INPUT")):
        assert not surface.is_managed(table, chain), (table, chain)


def test_chain_maps_split():
    assert set(iptables.CHAIN_MAP) == {"filter", "nat"}
    managed = {(t, c) for t, chains in iptables.CHAIN_MAP.items() for c in chains}
    retired = {(t, c) for t, chains in iptables.RETIRED_CHAIN_MAP.items() for c in chains}
    assert not managed & retired
    assert ("filter", "OUTPUT") in retired and ("mangle", "POSTROUTING") in retired


def test_before_surface():
    assert surface.before_surface("2.6.0")
    assert surface.before_surface("1.5.5")
    assert surface.before_surface("sconosciuta")
    assert surface.before_surface("")
    assert not surface.before_surface("2.7.0")
    assert not surface.before_surface("2.7.0+abc123")
    assert not surface.before_surface("3.0.0")


def rule(**kw):
    base = {f: None for f in surface._MATCH_FIELDS}
    base.update(id=kw.pop("id", 1), action="ACCEPT")
    base.update(kw)
    return SimpleNamespace(**base)


def test_loopback_and_catch_all_detection():
    assert surface._is_loopback_accept(rule(in_interface="lo"), set())
    assert not surface._is_loopback_accept(rule(in_interface="lo", port="22", protocol="tcp"), set())
    assert not surface._is_loopback_accept(rule(in_interface="lo", action="DROP"), set())
    assert not surface._is_loopback_accept(rule(in_interface="lo"), {1})
    assert surface._matches_all(rule(action="DROP"), set())
    assert not surface._matches_all(rule(action="DROP", state="NEW"), set())
    assert not surface._matches_all(rule(action="DROP"), {1})


def test_local_source():
    topo = flowmatch.Topology([], {"192.0.2.1", "127.0.0.1"}, None)
    flow = lambda src: flowmatch.Flow(proto="tcp", src=src, dst="192.0.2.1", sport=None, dport=22, reply_src="192.0.2.1")
    assert flowmatch.is_local_source(flow("127.0.0.1"), topo)
    assert flowmatch.is_local_source(flow("127.5.5.5"), topo)
    assert flowmatch.is_local_source(flow("192.0.2.1"), topo)
    assert not flowmatch.is_local_source(flow("198.51.100.7"), topo)
