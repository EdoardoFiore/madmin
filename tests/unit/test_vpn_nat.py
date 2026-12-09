"""NAT of the VPN servers (2.32.0): the internal networks see the client's own
address unless the instance asks for NAT towards the LANs (nat_lan)."""
import asyncio
from types import SimpleNamespace as NS

import pytest

from core.firewall import ir_vpn


def inst(**kw):
    return NS(**{"id": "wg_a", "interface": "wg_a", "subnet": "10.8.0.0/24", "tunnel_mode": "full", "routes": [],
                 "nat_lan": False, "direction": "server", **kw})


def nat(instance):
    """(destination, interface, every interface but that one) of each MASQUERADE."""
    out = ir_vpn.Chains("test")
    out.chain("NAT")
    ir_vpn.subnet_nat(out, "NAT", instance, "eth0")
    assert all(r["action"] == {"type": "masquerade"} for r in out.chains["NAT"])
    return [(r.get("daddr", {}).get("addr"), r["oif"], r.get("oif_not", False)) for r in out.chains["NAT"]]


SPLIT = [{"network": "192.168.1.0/24", "interface": "eth1"}, {"network": "10.50.0.0/16"},
         {"network": "203.0.113.0/24"}, {"network": "198.51.100.0/24", "interface": "eth2"}]


def test_full_tunnel():
    assert nat(inst()) == [(None, "eth0", False)]
    assert nat(inst(nat_lan=True)) == [(None, "wg_a", True)]
    # not settled yet: as off
    assert nat(inst(nat_lan=None)) == [(None, "eth0", False)]


def test_split_tunnel():
    # off: private networks without NAT, the others through their interface or the WAN
    assert nat(inst(tunnel_mode="split", routes=SPLIT)) == [
        ("203.0.113.0/24", "eth0", False), ("198.51.100.0/24", "eth2", False)]
    # on: a route without an interface is NATed wherever it leaves from
    assert nat(inst(tunnel_mode="split", routes=SPLIT, nat_lan=True)) == [
        ("192.168.1.0/24", "eth1", False), ("10.50.0.0/16", "wg_a", True),
        ("203.0.113.0/24", "wg_a", True), ("198.51.100.0/24", "eth2", False)]


def test_bad_routes_left_out():
    routes = [{"network": "nonsense"}, {"network": "fd00::/8"}, {"network": "203.0.113.0/24", "interface": "eth0; x"}]
    assert nat(inst(tunnel_mode="split", routes=routes, nat_lan=True)) == []


@pytest.mark.parametrize("network,private", [
    ("10.0.0.0/8", True), ("192.168.1.5", True), ("172.31.0.0/16", True), ("100.64.3.0/24", True),
    ("0.0.0.0/0", False), ("172.0.0.0/8", False), ("8.8.8.0/24", False)])
def test_is_private(network, private):
    assert ir_vpn.is_private(network) is private


def test_legacy_nat(monkeypatch):
    """What an instance did before 2.32.0 is what it keeps."""
    monkeypatch.setattr(ir_vpn, "_auto_route_natted", lambda network, wan: network == "10.50.0.0/16")

    def legacy(**kw):
        return ir_vpn.legacy_nat_lan(inst(**kw), False, "eth0")
    assert legacy() is False
    assert ir_vpn.legacy_nat_lan(inst(), True, "eth0") is True            # WireGuard clients with overrides
    assert legacy(tunnel_mode="split", routes=SPLIT[:1]) is True          # private, its own interface
    assert legacy(tunnel_mode="split", routes=SPLIT[1:2]) is True         # private, left from the WAN
    assert legacy(tunnel_mode="split", routes=[{"network": "10.60.0.0/16"}]) is False  # reached without NAT
    assert legacy(tunnel_mode="split", routes=SPLIT[2:]) is False         # public networks only


def test_settle_writes_only_undecided_rows():
    rows = [inst(nat_lan=None), inst(nat_lan=None, direction="client")]

    class Session:
        commits = 0

        async def execute(self, query):
            assert "nat_lan IS NULL" in str(query)
            return NS(scalars=lambda: NS(all=lambda: rows))

        async def commit(self):
            self.commits += 1

    from modules.wireguard.models import WgInstance

    async def client_nat(_):
        return True
    session = Session()
    assert asyncio.run(ir_vpn.settle_nat_lan(session, WgInstance, client_nat, "eth0")) == 2
    assert [r.nat_lan for r in rows] == [True, False] and session.commits == 1
