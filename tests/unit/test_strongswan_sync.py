"""strongSwan through madmind (2.21.0): the connections built from the rows,
initiate outcomes, the live status read back."""
import asyncio
from types import SimpleNamespace as NS

import pytest

from core.madmind.client import MOCK_KEY_ID, mock_open, mock_seal
from modules.strongswan import sync
from modules.strongswan.service import conn_name

TID = "3f6c1e9a-1111-4222-8333-944455556666"


def _tunnel(**kw):
    base = dict(id=TID, name="hq", ike_version="2", mode="main", local_address="", remote_address="203.0.113.9",
                local_id=None, remote_id=None, auth_method="psk", psk=mock_seal("ipsec_psk", 'k"\\ey'), ike_proposal="aes256-sha256-modp2048",
                ike_lifetime=28800, dpd_action="restart", dpd_delay=30, nat_traversal=True, enabled=True)
    base.update(kw)
    return NS(**base)


def _child(**kw):
    base = dict(name="lan", local_ts="192.168.1.0/24", remote_ts="10.0.0.0/24", esp_proposal="aes256-sha256",
                esp_lifetime=3600, start_action="trap", close_action="restart", enabled=True)
    base.update(kw)
    return NS(**base)


def test_conn_spec():
    spec = sync.conn_spec(_tunnel(), [_child(), _child(name="off", enabled=False)], MOCK_KEY_ID)
    assert spec["name"] == conn_name(TID) and spec["name"].startswith("madmin_")
    assert spec["version"] == 2 and spec["local_addrs"] == ["%any"] and spec["remote_addrs"] == ["203.0.113.9"]
    assert spec["proposals"] == ["aes256-sha256-modp2048"] and spec["encap"] is True
    assert spec["aggressive"] is False
    # the peer identity defaults to the remote address, and owns the key
    assert spec["remote"] == {"auth": "psk", "id": "203.0.113.9"} and spec["local"] == {"auth": "psk"}
    # sent sealed: madmind opens it
    assert spec["psk"]["owners"] == ["203.0.113.9"] and mock_open("ipsec_psk", spec["psk"]["secret"]) == 'k"\\ey'
    assert [c["name"] for c in spec["children"]] == ["lan"]
    child = spec["children"][0]
    assert child["local_ts"] == ["192.168.1.0/24"] and child["rekey_time"] == 3600
    assert child["dpd_action"] == "restart" and child["start_action"] == "trap"


def test_conn_spec_variants():
    spec = sync.conn_spec(_tunnel(ike_version="1", mode="aggressive", local_id="@me", remote_id="C=IT, O=Acme",
                                  local_address="198.51.100.1, 2001:db8::1", auth_method="pubkey", psk=""),
                          [_child(local_ts="10.1.0.5", remote_ts="10.2.0.0/16, 10.3.0.0/16")], MOCK_KEY_ID)
    assert spec["version"] == 1 and spec["aggressive"] is True
    assert spec["local_addrs"] == ["198.51.100.1", "2001:db8::1"]
    assert spec["local"]["id"] == "@me" and spec["remote"]["id"] == "C=IT, O=Acme"
    assert "psk" not in spec
    assert spec["children"][0]["local_ts"] == ["10.1.0.5/32"]
    assert spec["children"][0]["remote_ts"] == ["10.2.0.0/16", "10.3.0.0/16"]
    # Aggressive Mode exists only in IKEv1
    assert sync.conn_spec(_tunnel(mode="aggressive"), [_child()], MOCK_KEY_ID)["aggressive"] is False


@pytest.mark.parametrize("tunnel,children", [
    (dict(remote_address="peer\n}"), None),
    (dict(remote_address=""), None),
    (dict(ike_proposal="aes256 sha256"), None),
    (dict(ike_proposal="aes256-sha256-x25519-ke1__mlkem768"), None),
    (dict(ike_proposal="aes256-sha256-ke1-"), None),
    (dict(remote_id="x\ny"), None),
    (dict(ike_version="3"), None),
    (dict(dpd_action="explode"), None),
    (dict(psk=""), None),
    (dict(psk="plain"), None),
    (dict(psk=mock_seal("wg_psk", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")), None),
    (dict(psk=mock_seal("ipsec_psk", "k", "0123456789abcdef")), None),
    (dict(ike_lifetime=-1), None),
    ({}, []),
    ({}, [dict(name="a b")]),
    ({}, [dict(local_ts="10.0.0.0/33")]),
    ({}, [dict(start_action="go")]),
    ({}, [dict(), dict()]),
])
def test_conn_spec_refuses_bad_rows(tunnel, children):
    kids = [_child()] if children is None else [_child(**c) for c in children]
    with pytest.raises(ValueError):
        sync.conn_spec(_tunnel(**tunnel), kids, MOCK_KEY_ID)


def test_failed():
    name = conn_name(TID)
    assert sync.failed({"errors": [], "skipped": {}}, TID) is None
    assert sync.failed({"errors": [{"connection": name, "error": "boom"}], "skipped": {}}, TID) == "boom"
    assert sync.failed({"errors": [], "skipped": {TID: "no enabled Child SA"}}, TID) == "no enabled Child SA"
    assert sync.failed({"errors": [], "skipped": {}, "deferred": True}, TID)


def test_tunnel_status():
    name = conn_name(TID)
    reply = {"charon": True, "loaded": [name], "sas": [
        {"name": name, "state": "CONNECTING", "children": []},
        {"name": name, "state": "ESTABLISHED", "local_host": "198.51.100.1", "remote_host": "203.0.113.9",
         "initiator": True, "established": 42, "rekey_time": 100,
         "children": [{"name": "lan", "state": "INSTALLED", "bytes_in": 10, "bytes_out": 20,
                       "packets_in": 1, "packets_out": 2}]},
        {"name": "madmin_00000000", "state": "ESTABLISHED", "children": [{"name": "lan", "state": "INSTALLED"}]},
    ]}
    st = sync.tunnel_status(reply, TID)
    assert st["ike_state"] == "ESTABLISHED" and st["established_time"] == 42 and st["initiator"] is True
    assert st["child_sas"][0] == {"name": "lan", "state": "INSTALLED", "bytes_in": 10, "bytes_out": 20,
                                  "packets_in": 1, "packets_out": 2}
    assert sync.tunnel_status({"sas": []}, TID)["ike_state"] == "DISCONNECTED"
    # names are unique per connection only
    assert sync.installed_children(reply) == {(name, "lan"), ("madmin_00000000", "lan")}


class _Client:
    def __init__(self, reply):
        self.reply, self.calls = reply, []

    async def call(self, method, params=None, timeout=None):
        self.calls.append((method, params))
        return self.reply


@pytest.mark.parametrize("reply,ok,reason", [
    ({"success": True, "log": []}, True, ""),
    ({"success": False, "error": "establishing CHILD_SA 'lan' timed out", "log": []}, True, ""),
    # still retransmitting when the wait ends: started, not refused
    ({"success": False, "error": "CHILD_SA 'lan' not established after 5000ms",
      "log": ["retransmit 1 of request with message ID 0"]}, True, ""),
    ({"success": False, "error": "establishing IKE_SA failed",
      "log": ["received AUTHENTICATION_FAILED notify error"]}, False, "Authentication failed"),
    ({"success": False, "error": "establishing IKE_SA failed",
      "log": ["retransmit 2 of request with message ID 0"]}, False, "No response from peer"),
])
def test_initiate(monkeypatch, reply, ok, reason):
    client = _Client(reply)
    monkeypatch.setattr(sync, "get_client", lambda: client)
    got_ok, got_reason = asyncio.run(sync.initiate(TID, "lan"))
    assert got_ok is ok and got_reason.startswith(reason)
    method, params = client.calls[0]
    assert method == "ipsec_initiate" and params["ike"] == conn_name(TID) and params["child"] == "lan"


def test_mock_madmind_ipsec():
    from core.madmind.client import MockMadmindClient

    m = MockMadmindClient()
    spec = sync.conn_spec(_tunnel(), [_child()], MOCK_KEY_ID)
    r = asyncio.run(m.call("ipsec_apply", {"connections": [spec]}))
    assert r["loaded"] == [spec["name"]] and not r["deferred"]
    assert asyncio.run(m.call("ipsec_initiate", {"ike": spec["name"]}))["success"]
    st = asyncio.run(m.call("ipsec_status"))
    assert sync.tunnel_status(st, TID)["ike_state"] == "ESTABLISHED"
    r = asyncio.run(m.call("ipsec_apply", {"connections": []}))
    assert r["unloaded"] == [spec["name"]]
    assert asyncio.run(m.call("ipsec_status"))["sas"] == []


def test_initiate_reason():
    assert sync.initiate_reason("[IKE] retransmit 2 of request\n[IKE] establishing IKE_SA 'x' failed"
                                ).startswith("No response from peer")
    # charon gave up before a retransmit was logged
    assert sync.initiate_reason("[IKE] establishing IKE_SA 'madmin_ab' failed").startswith("No response from peer")
    assert sync.initiate_reason("[IKE] received AUTHENTICATION_FAILED\n[IKE] establishing IKE_SA 'x' failed"
                                ).startswith("Authentication failed")
    assert sync.initiate_reason("something else") == "something else"


def test_additional_key_exchange_syntax():
    """RFC 9370 additional key exchanges (strongSwan 6): ke1_<method> passes
    validation and reaches swanctl as typed; the defaults stay as they were."""
    pq = "aes256-sha256-x25519-ke1_mlkem768,aes256gcm16-ecp256-ke1_mlkem1024-ke2_mlkem768"
    spec = sync.conn_spec(_tunnel(ike_proposal=pq), [_child(esp_proposal="aes256-sha256-x25519-ke1_mlkem768")],
                          MOCK_KEY_ID)
    assert spec["proposals"] == pq.split(",")
    assert spec["children"][0]["esp_proposals"] == ["aes256-sha256-x25519-ke1_mlkem768"]
    from modules.strongswan import models
    assert models._PROPOSALS_RE.fullmatch(pq) and models._PROPOSALS_RE.fullmatch("aes256-sha256-modp2048")
    assert not models._PROPOSALS_RE.fullmatch("aes256-sha256-ke1__mlkem768")
    assert models.IpsecTunnel.model_fields["ike_proposal"].default == "aes256-sha256-modp2048"


@pytest.mark.parametrize("outcomes,started,error", [
    ({"lan": (True, ""), "dmz": (True, "")}, True, ""),
    # one child refused: the tunnel is up, the other is logged
    ({"lan": (True, ""), "dmz": (False, "Traffic selectors rejected")}, True, ""),
    ({"lan": (False, "No response from peer")}, False, "No response from peer"),
])
def test_bring_tunnel_up_initiates_every_child(monkeypatch, outcomes, started, error):
    """2.52.1: /start, the watchdog and the boot initiate each enabled Child
    SA by name. With the IKE name alone vici negotiated the IKE_SA only and
    the children waited for traffic or the watchdog (up to a minute)."""
    from modules.strongswan.service import StrongSwanService

    svc = StrongSwanService()
    calls = []

    async def initiate(tunnel_id, child=None):
        calls.append(child)
        return outcomes[child]

    async def children(tunnel, db):
        return list(outcomes)

    async def yes(*a, **k):
        return True

    async def applied(db, up=None):
        return {"loaded": [conn_name(TID)]}

    async def status(tunnel_id):
        return {"ike_state": "ESTABLISHED"}

    monkeypatch.setattr(svc, "_has_enabled_child_sa", yes)
    monkeypatch.setattr(svc, "_enabled_child_names", children)
    monkeypatch.setattr(svc, "get_tunnel_status", status)
    monkeypatch.setattr(sync, "apply", applied)
    monkeypatch.setattr(sync, "failed", lambda reply, tid: "")
    monkeypatch.setattr(sync, "initiate", initiate)
    tunnel = _tunnel()
    assert asyncio.run(svc.bring_tunnel_up(tunnel, None)) is started
    assert calls == list(outcomes) and None not in calls
    assert svc.last_initiate_error.startswith(error)
    if started:
        assert tunnel.status == "established"
