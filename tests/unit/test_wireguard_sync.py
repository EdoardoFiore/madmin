"""WireGuard through madmind (2.20.0): the interfaces built from the rows,
keys sealed by madmind (2.26.0), the live status read back."""
import asyncio
import base64
from types import SimpleNamespace as NS

import pytest

from core.madmind.client import MOCK_KEY_ID, mock_seal
from modules.wireguard import sync

KEY = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
KEY2 = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28="


def _seal(kind, value=KEY):
    return mock_seal(kind, value)


def test_keys():
    # Generated and sealed by madmind (mock): the backend sees blobs only
    priv, pub = asyncio.run(sync.generate_keypair())
    assert priv.startswith(f"mms1.{MOCK_KEY_ID}.wg_private.") and len(base64.b64decode(pub)) == 32
    assert asyncio.run(sync.generate_keypair("wg_client"))[0].split(".")[2] == "wg_client"
    assert asyncio.run(sync.generate_psk()).split(".")[2] == "wg_psk"
    # RFC 7748 section 6.1: Alice's key pair, public key derived by madmind
    from core import vault
    alice = base64.b64encode(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
    _, public = asyncio.run(vault.seal_reply("wg_private", alice))
    assert base64.b64decode(public).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    with pytest.raises(vault.VaultError):
        asyncio.run(vault.seal("wg_private", "not a key"))


def test_strip_keys():
    text = "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n[Peer]\n presharedkey=def\nPublicKey = x\n"
    out = sync.strip_keys(text)
    assert "abc" not in out and "def" not in out and "PublicKey = x" in out and "Address" in out


def test_server_spec():
    inst = NS(interface="wg_office", port=51820, subnet="10.8.0.0/24", private_key=_seal("wg_private"))
    clients = [
        NS(name="a", public_key=KEY2, preshared_key=_seal("wg_psk"), allocated_ip="10.8.0.2/32",
           remote_lans=["192.168.50.7/24"]),
        # a key left plain, sealed as another kind, or under another instance's key: left out
        NS(name="b", public_key=KEY, preshared_key=KEY, allocated_ip="10.8.0.3/32", remote_lans=[]),
        NS(name="c", public_key=KEY, preshared_key=_seal("wg_client"), allocated_ip="10.8.0.4/32", remote_lans=[]),
        NS(name="d", public_key=KEY, preshared_key=mock_seal("wg_psk", KEY, "0123456789abcdef"),
           allocated_ip="10.8.0.5/32", remote_lans=[]),
    ]
    spec = sync.server_spec(inst, clients, MOCK_KEY_ID)
    assert spec["name"] == "wg_office" and spec["listen_port"] == 51820
    assert spec["private_key"] == inst.private_key
    assert spec["addresses"] == ["10.8.0.1/24"]
    assert spec["peers"] == [{"public_key": KEY2, "preshared_key": clients[0].preshared_key,
                              "allowed_ips": ["10.8.0.2/32", "192.168.50.0/24"]}]
    # the tunnel IP is inside the interface's prefix: only the remote LAN is routed
    assert spec["routes"] == ["192.168.50.0/24"]
    with pytest.raises(ValueError):
        sync.server_spec(NS(**{**vars(inst), "private_key": KEY}), [], MOCK_KEY_ID)


def test_client_spec(monkeypatch):
    profile = "[Interface]\nDNS = 10.0.0.53, corp.example\n"
    inst = NS(interface="wcliup", subnet="10.9.0.5/32", private_key=_seal("wg_private"), upstream_public_key=KEY2,
              upstream_preshared_key=None, upstream_allowed_ips="0.0.0.0/0, 10.9.0.0/24",
              upstream_endpoint="[2001:db8::1]:51820", persistent_keepalive=0, imported_config=profile)
    spec = asyncio.run(sync.client_spec(inst, MOCK_KEY_ID))
    assert spec["addresses"] == ["10.9.0.5/32"] and spec["dns"] == ["10.0.0.53"]
    peer = spec["peers"][0]
    assert peer["endpoint"] == "[2001:db8::1]:51820" and peer["keepalive"] == 25
    assert spec["routes"] == ["0.0.0.0/0", "10.9.0.0/24"]
    with pytest.raises(ValueError):
        asyncio.run(sync.client_spec(NS(**{**vars(inst), "upstream_endpoint": "host-without-port"}), MOCK_KEY_ID))


def test_client_profile():
    # composed by madmind with the sealed keys opened
    from modules.wireguard.service import WireGuardService
    inst = NS(tunnel_mode="full", routes=[], default_allowed_ips=None, site_to_site=False, dns_servers=[],
              public_key=KEY2, port=51820)
    client = NS(name="alice", allowed_ips=None, dns=None, allocated_ip="10.8.0.2/32",
                private_key=_seal("wg_client"), preshared_key=_seal("wg_psk", KEY2))
    conf = asyncio.run(WireGuardService.generate_client_config(inst, client, "vpn.example.com"))
    assert f"PrivateKey = {KEY}" in conf and f"PresharedKey = {KEY2}" in conf
    assert "Endpoint = vpn.example.com:51820" in conf and "DNS = 8.8.8.8, 1.1.1.1" in conf
    # the server's own key is never rendered into a profile
    from core.madmind.client import MadmindError
    from core import vault
    with pytest.raises((vault.VaultError, MadmindError)):
        asyncio.run(WireGuardService.generate_client_config(
            inst, NS(**{**vars(client), "private_key": _seal("wg_private")}), "vpn.example.com"))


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
    spec = {"name": "wg0", "private_key": _seal("wg_private"), "peers": [{"public_key": KEY2, "allowed_ips": ["10.8.0.2/32"]}]}
    r = asyncio.run(m.call("wg_apply", {"interfaces": [spec]}))
    assert r["created"] == ["wg0"]
    st = asyncio.run(m.call("wg_status"))
    assert st["interfaces"][0]["peers"][0]["public_key"] == KEY2
    assert m.wg["wg0"]["private_key"] == KEY  # opened, as madmind does
    assert asyncio.run(m.call("wg_apply", {"interfaces": []}))["removed"] == ["wg0"]
    # a key not sealed is refused
    from core.madmind.client import MadmindError
    with pytest.raises(MadmindError):
        asyncio.run(m.call("wg_apply", {"interfaces": [{**spec, "private_key": KEY}]}))


def test_instance_read_carries_every_field():
    """Up to 2.31.0 the API left out direction, site_to_site and the upstream
    fields: a client instance looked like a server, site-to-site always off."""
    from modules.wireguard.models import WgInstance
    from modules.wireguard.router import _instance_read
    inst = WgInstance(id="wg_up", name="up", interface="wg_up", private_key=_seal("wg_private"), public_key=KEY2,
                      direction="client", upstream_endpoint="vpn.example.com:51820", upstream_status="connected",
                      site_to_site=True, site_to_site_lans=["10.1.0.0/24"])
    out = _instance_read(inst, running=True, client_count=2).model_dump()
    assert out["direction"] == "client" and out["upstream_endpoint"] == "vpn.example.com:51820"
    assert out["site_to_site"] is True and out["site_to_site_lans"] == ["10.1.0.0/24"]
    assert out["upstream_status"] == "connected" and out["status"] == "running" and out["client_count"] == 2
    assert inst.private_key not in str(out)
