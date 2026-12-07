"""Packet tracer (2.18.0): madmind's trace as the panel shows it."""
import uuid
from types import SimpleNamespace

from core.firewall import router
from core.madmind.client import MockMadmindClient

RID = str(uuid.uuid4())


class _Session:
    def __init__(self, rows):
        self.rows = rows

    async def get(self, model, key):
        return self.rows.get(str(key))


def _patch(monkeypatch, seqs):
    async def seq_map(session, chain, table="filter"):
        return seqs.get(chain, {})
    monkeypatch.setattr(router, "_seq_map", seq_map)


async def test_rule_and_module_steps(monkeypatch):
    _patch(monkeypatch, {"INPUT": {RID: 3}})
    session = _Session({RID: SimpleNamespace(action="ACCEPT", nat_pool_id=None)})
    res = {
        "hook": "input", "iif": "eth0",
        "steps": [
            {"hook": "prerouting", "chain": "prerouting", "index": 0, "action": "dnat", "result": "no_match"},
            {"hook": "input", "chain": "mod_wireguard_input", "index": 0, "comment": "wg0",
             "action": "accept", "result": "no_match"},
            {"hook": "input", "chain": "mod_wireguard_input", "index": 1, "action": "jump", "result": "match"},
            {"hook": "input", "chain": "input", "index": 4, "comment": f"ID_{RID}", "action": "accept",
             "result": "match"},
        ],
        "decision": {"decision": "allowed", "hook": "input", "chain": "input", "rule": f"ID_{RID}"},
        "notes": [],
    }
    out = await router._trace_view(session, res, "203.0.113.5")
    assert out["chain"] == "INPUT" and out["in_interface"] == "eth0"
    assert out["steps"] == [
        {"module": "mod_wireguard_input", "comment": "wg0", "action": "ACCEPT", "result": "no"},
        {"rule_id": RID, "seq": 3, "action": "ACCEPT", "result": "match"},
    ]
    assert out["decision"] == {"rule_id": RID, "seq": 3, "action": "ACCEPT"}
    assert out["snat"] is None


async def test_automatic_and_module_decisions(monkeypatch):
    _patch(monkeypatch, {})
    session = _Session({})

    async def decide(v, hook="input"):
        res = {"hook": hook, "steps": [], "decision": v, "notes": []}
        return (await router._trace_view(session, res, "10.0.0.5"))["decision"]

    assert await decide({"decision": "allowed", "chain": "input", "rule": "MADMIN_BUILTIN_LOOPBACK"}) == \
        {"auto": "loopback", "action": "ACCEPT"}
    assert await decide({"decision": "denied", "chain": "input", "rule": "MADMIN_INPUT_IMPLICIT_DENY"}) == \
        {"auto": "implicit_deny", "action": "DROP"}
    assert await decide({"decision": "denied", "chain": "gw_protect"}) == \
        {"auto": "gateway_protection", "action": "DROP"}
    assert await decide({"decision": "allowed", "chain": "mod_openvpn_input", "rule": "ovpn"}) == \
        {"module": "mod_openvpn_input", "comment": "ovpn", "action": "ACCEPT"}
    assert await decide({"decision": "uncertain", "chain": "input"}) == {"auto": "uncertain", "action": "?"}
    assert await decide({"decision": "allowed"}, hook=None) == {"auto": "local_output", "action": "ACCEPT"}


async def test_prerouting_drop_is_not_local_output(monkeypatch):
    _patch(monkeypatch, {})
    res = {"steps": [], "notes": [], "decision": {"decision": "denied", "hook": "prerouting", "chain": "prerouting"}}
    out = await router._trace_view(_Session({}), res, "10.0.0.5")
    assert out["chain"] == "PREROUTING"
    assert out["decision"] == {"auto": "engine", "action": "DROP"}


async def test_forward_policy_nat(monkeypatch):
    _patch(monkeypatch, {"FORWARD": {RID: 1}})
    session = _Session({RID: SimpleNamespace(action="ACCEPT", nat_pool_id=None)})
    res = {
        "hook": "forward", "iif": "lan0", "oif": "wan0", "steps": [], "notes": [],
        "decision": {"decision": "allowed", "hook": "forward", "chain": "mfwd_lan0_wan0", "rule": f"ID_{RID}"},
        "snat": {"chain": "postrouting", "comment": f"MADMIN_AUTO_NAT_{RID}", "action": "snat",
                 "addr": "198.51.100.7"},
    }
    out = await router._trace_view(session, res, "10.0.0.5")
    assert out["out_interface"] == "wan0"
    assert out["snat"] == {"kind": "snat", "ip": "198.51.100.7", "pool": None, "rule_id": RID, "seq": 1}


async def test_mock_trace():
    res = await MockMadmindClient().call("firewall_trace", {"ruleset": {}, "packet": {}})
    assert res["decision"]["decision"] == "uncertain" and res["steps"] == []
