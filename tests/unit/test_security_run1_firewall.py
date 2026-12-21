"""Regressions for the security audit run-1 firewall-statefulness findings (2.56.x):

- Lead 6: a stopped/disabled IPsec tunnel emits no forward ACCEPT / NAT exemption.
- Lead 7: the VPN 'replies to the clients' accept is stateful (ESTABLISHED,RELATED),
          so no forwarded segment can open NEW connections to the clients, and
          OpenVPN client-to-client cannot bypass the group rules.
"""
import asyncio
from types import SimpleNamespace as NS

import pytest

from core.firewall import ir_vpn


class FakeSession:
    """Returns the queued results in call order, ignoring the query itself."""
    def __init__(self, results):
        self._results = list(results)

    async def execute(self, _query):
        rows = self._results.pop(0) if self._results else []
        return NS(scalars=lambda: NS(all=lambda: rows))


def _noop_helpers(monkeypatch):
    async def agroups(*a, **k):
        return None
    monkeypatch.setattr(ir_vpn, "groups", agroups)
    monkeypatch.setattr(ir_vpn, "s2s_accepts", lambda *a, **k: None)
    monkeypatch.setattr(ir_vpn, "forward_policy", lambda *a, **k: None)
    monkeypatch.setattr(ir_vpn, "subnet_nat", lambda *a, **k: None)


def _reply_accepts(chains, iface):
    """The oif-<iface> accept rules in MOD_*_FORWARD."""
    out = []
    for name, rules in chains.items():
        if name.endswith("_FORWARD"):
            for r in rules:
                if r.get("action") == {"type": "accept"} and r.get("oif") == iface:
                    out.append(r)
    return out


# ----------------------------------------------------------------- lead 7

def test_openvpn_reply_accept_is_stateful(monkeypatch):
    from modules.openvpn.hooks import firewall_ir
    from modules.openvpn.service import OpenVPNService as svc
    _noop_helpers(monkeypatch)
    monkeypatch.setattr(svc, "_get_default_interface", staticmethod(lambda: "eth0"))

    inst = NS(id="tun0", direction="server", interface="tun0", subnet="10.8.0.0/24",
              firewall_default_policy="DROP", tunnel_mode="full", protocol="udp", port=1194,
              routes=[], nat_lan=False, created_at=0)
    chains = asyncio.run(firewall_ir.run(FakeSession([[inst], []])))["chains"]
    accepts = _reply_accepts(chains, "tun0")
    assert accepts, "expected a reply accept for oif tun0"
    for r in accepts:
        assert r.get("ct_state") == ["established", "related"], r


def test_wireguard_reply_accept_is_stateful(monkeypatch):
    from modules.wireguard.hooks import firewall_ir
    _noop_helpers(monkeypatch)
    monkeypatch.setattr(ir_vpn, "client_mode", lambda *a, **k: None)
    import modules.wireguard.service as wgsvc
    monkeypatch.setattr(wgsvc.WireGuardService, "_get_default_interface",
                        staticmethod(lambda: "eth0"), raising=False)

    inst = NS(id="wg0", direction="server", interface="wg0", subnet="10.9.0.0/24", port=51820,
              firewall_default_policy="DROP", tunnel_mode="full", routes=[], nat_lan=False,
              default_allowed_ips=None, site_to_site=False, created_at=0)
    # instances, then clients (empty) — WG hook may query more; extra empties are safe
    chains = asyncio.run(firewall_ir.run(FakeSession([[inst], [], [], []])))["chains"]
    accepts = _reply_accepts(chains, "wg0")
    assert accepts, "expected a reply accept for oif wg0"
    for r in accepts:
        assert r.get("ct_state") == ["established", "related"], r


# ----------------------------------------------------------------- lead 6

def test_ipsec_disabled_tunnel_emits_no_forward():
    from modules.strongswan.hooks import firewall_ir
    tunnel = NS(id="t1", enabled=False, created_at=0)
    out = asyncio.run(firewall_ir.run(FakeSession([[tunnel]])))["chains"]
    assert out.get("MOD_IPSEC_FORWARD", []) == []
    assert out.get("MOD_IPSEC_NAT", []) == []
