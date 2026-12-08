"""OpenVPN through madmind (2.22.0): the instances built from the rows, the
live status read back, the disconnection of a client."""
import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace as NS

import pytest

from core.madmind.client import MOCK_KEY_ID, mock_open, mock_seal
from modules.openvpn import sync

CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
TLS = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 client key-----"


def _server(**kw):
    base = dict(id="office", interface="tun94", port=1194, protocol="udp", subnet="10.8.0.0/24",
                direction="server", tunnel_mode="split", routes=[{"network": "192.168.10.0/24"}],
                dns_servers=["10.8.0.1"], cipher="AES-256-GCM", auth="SHA256", tls_version_min="1.2",
                site_to_site=False, site_to_site_lans=[], enabled=True,
                server_cert_expiry=datetime(2036, 1, 1, tzinfo=timezone.utc),
                ca_cert=CA, server_cert=CA, crl="-----BEGIN X509 CRL-----\nAA\n-----END X509 CRL-----",
                server_key=mock_seal("ovpn_server_key", KEY), tls_server_key=mock_seal("ovpn_tls_server", TLS))
    base.update(kw)
    return NS(**base)


def _srv_spec(inst, clients):
    return sync.server_spec(inst, clients, MOCK_KEY_ID)


def _client(**kw):
    base = dict(name="alice", allocated_ip="10.8.0.2/32", remote_lans=[], revoked=False)
    base.update(kw)
    return NS(**base)


def _ovpn(extra=""):
    return (f"client\ndev tun\nproto udp4\nremote vpn.example.net 1195\nauth-user-pass\n{extra}"
            f"<ca>\n{CA}\n</ca>\n<cert>\n{CA}\n</cert>\n<key>\n{KEY}\n</key>\n<tls-crypt-v2>\n{TLS}\n</tls-crypt-v2>\n")


def _sealed(text):
    return asyncio.run(sync.seal_profile(text))


def _imported(**kw):
    base = dict(id="cli_hq", interface="tclihq", direction="client", imported_config=_sealed(_ovpn()),
                auth_username="user", auth_password=mock_seal("ovpn_password", 'p"w'), enabled=True)
    base.update(kw)
    return NS(**base)


def _spec(inst):
    return sync.client_spec(inst, MOCK_KEY_ID)


def test_server_spec():
    spec = _srv_spec(_server(), [
        _client(),
        _client(name="branch", allocated_ip="10.8.0.3/32", remote_lans=["172.16.5.7/24"]),
        _client(name="gone", allocated_ip="10.8.0.4/32", revoked=True),
    ])
    assert spec["id"] == "office" and spec["interface"] == "tun94" and spec["running"] is True
    assert spec["revision"] == "2036-01-01T00:00:00+00:00" and "client" not in spec
    s = spec["server"]
    assert (s["port"], s["proto"], s["subnet"]) == (1194, "udp", "10.8.0.0/24")
    assert s["dns"] == ["10.8.0.1"] and s["redirect_gateway"] is False
    assert s["push_routes"] == ["192.168.10.0/24"]
    # a client's LAN: its iroute and a kernel route of the server
    assert s["clients"] == [{"common_name": "alice", "address": "10.8.0.2", "iroutes": []},
                            {"common_name": "branch", "address": "10.8.0.3", "iroutes": ["172.16.5.0/24"]}]
    assert s["routes"] == ["172.16.5.0/24"]
    # 2.27.0: the PKI from the row, keys sealed (madmind opens them)
    assert s["pki"]["ca"] == CA and s["pki"]["crl"].startswith("-----BEGIN X509 CRL")
    assert mock_open("ovpn_server_key", s["pki"]["key"]) == KEY
    assert mock_open("ovpn_tls_server", s["pki"]["tls_crypt_v2"]) == TLS


def test_server_spec_modes():
    s = _srv_spec(_server(tunnel_mode="full", dns_servers=[], site_to_site=True,
                                 site_to_site_lans=["192.168.50.0/24"], enabled=False), [])
    assert s["running"] is False
    s = s["server"]
    # full tunnel: the default gateway, no split routes; the old default DNS
    assert s["redirect_gateway"] is True and s["dns"] == sync.DEFAULT_DNS
    assert s["push_routes"] == ["192.168.50.0/24"]


@pytest.mark.parametrize("kw", [
    dict(id="../etc"), dict(interface="tun+"), dict(port=0), dict(subnet="10.8.0.0/31"),
    dict(subnet="fd00::/64"), dict(cipher="AES-256-GCM\nscript-security 2"), dict(protocol="icmp"),
    dict(routes=[{"network": "10.0.0.0/8\nup /bin/sh"}]), dict(dns_servers=["8.8.8.8\npush x"]),
    dict(ca_cert=None), dict(crl=None), dict(server_key=KEY), dict(server_key=mock_seal("ovpn_client_key", KEY)),
    dict(tls_server_key=mock_seal("ovpn_tls_server", TLS, "0123456789abcdef")),
])
def test_server_spec_refuses_bad_rows(kw):
    with pytest.raises((ValueError, TypeError)):
        _srv_spec(_server(**kw), [])


def test_server_spec_leaves_out_bad_clients():
    s = _srv_spec(_server(), [
        _client(name="../x"), _client(name="far", allocated_ip="10.9.0.2/32"),
        _client(name="net", allocated_ip="10.8.0.0/32"), _client(name="lan", remote_lans=["fd00::/64"]),
        _client(name="ok", allocated_ip="10.8.0.9"),
    ])["server"]
    assert [c["common_name"] for c in s["clients"]] == ["ok"]


def test_seal_profile():
    """2.26.0: the key and TLS blocks of the stored .ovpn are sealed blobs;
    the CA and certificate stay as they are; sealing twice changes nothing."""
    stored = _sealed(_ovpn())
    assert KEY not in stored and TLS not in stored and CA in stored
    assert sync.profile_sealed(stored) and not sync.profile_sealed(_ovpn())
    assert _sealed(stored) == stored
    with pytest.raises(ValueError):
        _sealed("client\n<key>\nbad\x01block\n</key>\n")


def test_client_spec():
    spec = _spec(_imported())
    assert spec["id"] == "cli_hq" and "server" not in spec
    c = spec["client"]
    assert (c["remote"], c["port"], c["proto"]) == ("vpn.example.net", 1195, "udp")
    assert c["ca"] == CA and c["cert"] == CA
    # sent sealed: madmind opens them
    assert mock_open("ovpn_key", c["key"]) == KEY
    assert c["tls"]["kind"] == "crypt_v2" and mock_open("ovpn_tls", c["tls"]["key"]) == TLS
    assert c["credentials"]["username"] == "user"
    assert mock_open("ovpn_password", c["credentials"]["password"]) == 'p"w'
    from core.madmind.client import MockMadmindClient
    m = MockMadmindClient("/nonexistent")
    asyncio.run(m.call("ovpn_apply", {"instances": [spec]}))
    assert m.ovpn["cli_hq"]["client"]["key"] == KEY


def test_client_spec_tls_auth_and_no_credentials():
    text = ("client\nremote 203.0.113.1\nkey-direction 0\n"
            f"<ca>\n{CA}\n</ca>\n<tls-auth>\n{TLS}\n</tls-auth>\n")
    c = _spec(_imported(imported_config=_sealed(text), auth_username=None, auth_password=None))["client"]
    assert c["tls"]["kind"] == "auth" and c["tls"]["direction"] == 0 and mock_open("ovpn_tls", c["tls"]["key"]) == TLS
    assert "credentials" not in c and "cert" not in c and c["port"] == 1194


@pytest.mark.parametrize("kw", [
    dict(imported_config=None),
    dict(imported_config="client\nremote -x\n<ca>\nA\n</ca>\n"),
    dict(imported_config="client\nremote h\n"),
    dict(imported_config=f"client\nremote h\n<ca>\n{CA}\n</ca>\n<cert>\n{CA}\n</cert>\n"),
    dict(auth_password="plain"),
    dict(auth_password=mock_seal("ovpn_key", "x")),
    dict(auth_password=mock_seal("ovpn_password", "x", "0123456789abcdef")),
    dict(imported_config=_ovpn()),
    dict(interface="tun 0"),
])
def test_client_spec_refuses_bad_rows(kw):
    with pytest.raises((ValueError, TypeError)):
        _spec(_imported(**kw))


def test_directives_in_the_ovpn_are_ignored():
    """Only remote, proto and the inline blocks are taken: a directive of
    the imported file never reaches the configuration madmind writes."""
    spec = _spec(_imported(imported_config=_sealed(_ovpn("script-security 2\nup /bin/evil\n"))))
    assert "evil" not in repr(spec) and "script-security" not in repr(spec)


def test_failed():
    reply = {"errors": [{"instance": "office", "error": "systemctl start: failed"}], "skipped": {"x": "bad"}}
    assert sync.failed(reply, "office") == "systemctl start: failed"
    assert sync.failed(reply, "x") == "bad"
    assert sync.failed(reply, "other") is None


def test_status_shapes():
    live = {"office": {"id": "office", "active": True, "state": "", "bytes_in": 0, "bytes_out": 0, "connected": [
        {"common_name": "alice", "real_address": "198.51.100.7:51000", "virtual_address": "10.8.0.2",
         "bytes_received": 1200, "bytes_sent": 3400, "connected_since": 1796637600}]},
        "cli_hq": {"id": "cli_hq", "active": True, "state": "CONNECTED", "tunnel_ip": "10.9.0.6",
                   "bytes_in": 7, "bytes_out": 8, "connected": []}}
    assert sync.is_running(live, "office") and not sync.is_running(live, "nope")
    c = sync.connected_clients(live, "office")
    assert c[0]["common_name"] == "alice" and c[0]["connected_since_epoch"] == 1796637600
    u = sync.upstream_status(live, "cli_hq")
    assert u == {"state": "CONNECTED", "connected": True, "tunnel_ip": "10.9.0.6", "bytes_in": 7, "bytes_out": 8,
                 "systemd_active": True}
    assert sync.upstream_status({}, "cli_hq")["state"] == "unknown"


class _Client:
    def __init__(self, reply):
        self.reply, self.calls = reply, []

    async def call(self, method, params=None, timeout=None):
        self.calls.append((method, params))
        return self.reply


def test_kill(monkeypatch):
    client = _Client({"killed": True})
    monkeypatch.setattr(sync, "get_client", lambda: client)
    assert asyncio.run(sync.kill("office", "alice")) is True
    assert client.calls == [("ovpn_kill", {"id": "office", "common_name": "alice"})]


def test_mock_madmind_ovpn():
    from core.madmind.client import MockMadmindClient

    m = MockMadmindClient()
    spec = _srv_spec(_server(), [_client()])
    r = asyncio.run(m.call("ovpn_apply", {"instances": [spec]}))
    assert r["written"] == ["office"] and r["started"] == ["office"]
    # madmind opens the server key and the tls-crypt-v2 key
    assert m.ovpn["office"]["server"]["pki"]["key"] == KEY and m.ovpn["office"]["server"]["pki"]["tls_crypt_v2"] == TLS
    live = {i["id"]: i for i in asyncio.run(m.call("ovpn_status"))["instances"]}
    assert sync.is_running(live, "office")
    spec["running"] = False
    assert asyncio.run(m.call("ovpn_apply", {"instances": [spec]}))["stopped"] == ["office"]
    assert asyncio.run(m.call("ovpn_apply", {"instances": []}))["removed"] == ["office"]
