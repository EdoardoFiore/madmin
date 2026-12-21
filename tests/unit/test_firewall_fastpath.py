"""Fast path (2.17.0): which devices go in the flowtable."""
import json

from core.firewall.fastpath import devices_from_ip_json


def link(name, kind=None, link_type="ether", slave=None):
    d = {"ifname": name, "link_type": link_type}
    info = {}
    if kind:
        info["info_kind"] = kind
    if slave:
        info["info_slave_kind"] = slave
    if info:
        d["linkinfo"] = info
    return d


def test_kept_and_left_out():
    links = [
        link("lo", link_type="loopback"),
        link("ens18"), link("ens19"),
        link("ens19.10", "vlan"),
        link("bond0", "bond"), link("ens20", slave="bond"),
        link("veth1", "veth"),
        link("br0", "bridge"), link("dummy0", "dummy"),
        link("wg0", "wireguard", link_type="none"),
        link("tun0", "tun", link_type="none"), link("tap0", "tun"),
        link("vti0", "vti", link_type="ipip"),
    ]
    assert devices_from_ip_json(json.dumps(links)) == ["bond0", "ens18", "ens19", "ens19.10", "veth1"]


def test_empty_output():
    assert devices_from_ip_json("") == []
    assert devices_from_ip_json("[]") == []
