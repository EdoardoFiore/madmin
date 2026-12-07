"""WireGuard through madmind (2.20.0): the interfaces built from the rows,
keys made in process, the live status read back."""
import asyncio
import base64
from types import SimpleNamespace as NS

import pytest

from modules.wireguard import sync

KEY = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
KEY2 = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28="


def test_keys():
    # RFC 7748 section 6.1: Alice's key pair
    alice = base64.b64encode(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
    assert base64.b64decode(sync.public_key(alice)).hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    priv, pub = sync.generate_keypair()
    assert len(base64.b64decode(priv)) == 32 and sync.public_key(priv) == pub
    assert len(base64.b64decode(sync.generate_psk())) == 32
    with pytest.raises(ValueError):
        sync.public_key("not a key")


def test_server_spec():
    inst = NS(interface="wg_office", port=51820, subnet="10.8.0.0/24", private_key=KEY)
    clients = [
        NS(name="a", public_key=KEY2, preshared_key=KEY, allocated_ip="10.8.0.2/32",
           remote_lans=["192.168.50.7/24"]),
    ]
    spec = sync.server_spec(inst, clients)
    assert spec["name"] == "wg_office" and spec["listen_port"] == 51820
    assert spec["addresses"] == ["10.8.0.1/24"]
    assert spec["peers"] == [{"public_key": KEY2, "preshared_key": KEY,
                              "allowed_ips": ["10.8.0.2/32", "192.168.50.0/24"]}]
    # the tunnel IP is inside the interface's prefix: only the remote LAN is routed
    assert spec["routes"] == ["192.168.50.0/24"]


def test_client_spec(monkeypatch):
    profile = "[Interface]\nPrivateKey = x\nDNS = 10.0.0.53, corp.example\n"
    inst = NS(interface="wcliup", subnet="10.9.0.5/32", private_key=KEY, upstream_public_key=KEY2,
              upstream_preshared_key=None, upstream_allowed_ips="0.0.0.0/0, 10.9.0.0/24",
              upstream_endpoint="[2001:db8::1]:51820", persistent_keepalive=0, imported_config=profile)
    spec = asyncio.run(sync.client_spec(inst))
    assert spec["addresses"] == ["10.9.0.5/32"] and spec["dns"] == ["10.0.0.53"]
    peer = spec["peers"][0]
    assert peer["endpoint"] == "[2001:db8::1]:51820" and peer["keepalive"] == 25
    assert spec["routes"] == ["0.0.0.0/0", "10.9.0.0/24"]
    with pytest.raises(ValueError):
        asyncio.run(sync.client_spec(NS(**{**vars(inst), "upstream_endpoint": "host-without-port"})))


def test_split_endpoint():
    assert sync.split_endpoint("vpn.example.com:51820") == ("vpn.example.com", 51820)
    assert sync.split_endpoint("[::1]:1") == ("::1", 1)
    for bad in ("x", "x:0", "x:65536", ":1", "x:1a"):
        with pytest.raises(ValueError):
            sync.split_endpoint(bad)


def test_status_shapes():
    iface = {"name": "wg0", "up": True, "peers": [
        {"public_key": KEY2, "allowed_ips": ["10.8.0.2/32"], "endpoint": "198.51.100.1:4000",
         "last_handshake": 0, "rx_bytes": 5, "tx_bytes": 6}]}
    peers = sync.peer_status(iface)
    assert peers[KEY2]["is_connected"] is False and peers[KEY2]["rx_bytes"] == 5
    assert sync.upstream_status(iface)["state"] == "disconnected"
    assert sync.upstream_status(None)["state"] == "unknown"
    assert sync.failed({"errors": [{"interface": "wg0", "error": "boom"}]}, "wg0") == "boom"
    assert sync.failed({"errors": []}, "wg0") is None


def test_mock_madmind_round_trip():
    from core.madmind.client import MockMadmindClient
    m = MockMadmindClient("/nonexistent")
    spec = {"name": "wg0", "private_key": KEY, "peers": [{"public_key": KEY2, "allowed_ips": ["10.8.0.2/32"]}]}
    r = asyncio.run(m.call("wg_apply", {"interfaces": [spec]}))
    assert r["created"] == ["wg0"]
    st = asyncio.run(m.call("wg_status"))
    assert st["interfaces"][0]["peers"][0]["public_key"] == KEY2
    assert asyncio.run(m.call("wg_apply", {"interfaces": []}))["removed"] == ["wg0"]
