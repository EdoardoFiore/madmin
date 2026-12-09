"""Firewall engine (core/firewall/nft_engine.py): counters by rule id, the mock
daemon's firewall calls."""
import asyncio

from core.firewall import nft_engine
from core.madmind.client import MockMadmindClient


def test_digest_ignores_key_order():
    assert nft_engine.digest({"a": 1, "b": [1, 2]}) == nft_engine.digest({"b": [1, 2], "a": 1})
    assert nft_engine.digest({"a": 1}) != nft_engine.digest({"a": 2})


def test_counters_by_rule_id(monkeypatch):
    rid = "0b0c4a52-8a3e-4c1f-9d1e-2f6b3a4c5d6e"

    class Fake:
        async def call(self, method, params=None, timeout=None):
            assert method == "firewall_counters"
            return {"rules": [
                {"chain": "input", "comment": f"ID_{rid}", "packets": 3, "bytes": 300},
                {"chain": "forward", "comment": f"MADMIN_AUTO_DNAT_{rid}", "packets": 2, "bytes": 20},
                {"chain": "input", "comment": "MADMIN_BUILTIN_ESTABLISHED", "packets": 9, "bytes": 9},
                {"chain": "input", "comment": f"ID_{rid}_x", "packets": 1, "bytes": 1},
            ]}

    import core.madmind
    monkeypatch.setattr(core.madmind, "get_client", lambda: Fake())
    assert asyncio.run(nft_engine.read_counters()) == {rid: (5, 320)}


def test_request_before_start_is_noop():
    nft_engine.request_reconcile()


def test_mock_firewall_calls():
    c = MockMadmindClient()
    ruleset = {"sets": [{"name": "s", "elements": ["10.0.0.0/8"]}],
               "chains": [{"name": "input", "hook": "input", "rules": [{"action": {"type": "accept"}}]}]}
    reply = asyncio.run(c.call("firewall_apply", ruleset))
    assert reply == {"changed": True, "chains": 1, "rules": 1, "sets": 1, "elements": 1, "pending_until": None}
    assert asyncio.run(c.call("firewall_counters")) == {"rules": []}
    assert asyncio.run(c.call("firewall_status"))["loaded"] is False
