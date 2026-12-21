"""Reverse proxy through madmind (2.25.0): hosts and access lists from the
rows, every value checked as madmind-api's revproxy.rs checks it."""
import asyncio
import ipaddress
import uuid
from types import SimpleNamespace as NS

import pytest

from core.madmind.client import MadmindError, MockMadmindClient
from modules.reverseproxy import service, sync

ACL_ID = uuid.UUID("1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed")


def _acl(**kw):
    base = dict(id=ACL_ID, name="office", satisfy_any=True, pass_auth_to_upstream=False,
                auths=[NS(username="ann", password_hash="$2b$12$abc")],
                rules=[NS(action="deny", subject="10.9.0.1", order=2),
                       NS(action="allow", subject="10.0.0.0/255.0.0.0", order=1)])
    base.update(kw)
    return NS(**base)


def _host(**kw):
    base = dict(id=uuid.UUID("0f8fad5b-d9cb-469f-a165-70867728950e"), name="app",
                domains=[NS(domain="App.Example.com."), NS(domain="www.example.com")],
                forward_scheme="http", forward_host=" 10.0.0.5 ", forward_port=8080, access_list_id=None,
                certificate=None, force_https=False, http2_support=True, block_exploits=True,
                caching_enabled=False, websockets_support=True, custom_nginx_config="client_max_body_size 5m;")
    base.update(kw)
    return NS(**base)


@pytest.mark.parametrize("d,ok", [
    ("app.example.com", True), ("a-b.co", True), ("example", False), ("a..b", False), ("-a.com", False),
    ("a.c0m", False), ("*.example.com", False), ("a b.com", False), ("x." + "a" * 64, False),
])
def test_domain_ok(d, ok):
    assert sync.domain_ok(d) is ok


@pytest.mark.parametrize("h,ok", [
    ("10.0.0.5", True), ("fd00::1", True), ("backend.lan", True), ("app_1", True),
    ("", False), ("a b", False), ("x;y", False), ("h:80", False), ("fe80::1%eth0", False),
])
def test_forward_host_ok(h, ok):
    assert sync.forward_host_ok(h) is ok


def test_subject_and_names():
    assert sync.subject("10.0.0.0/255.0.0.0") == "10.0.0.0/8"
    assert sync.subject("10.0.0.5") == "10.0.0.5"
    assert sync.subject("2001:db8::/32") == "2001:db8::/32"
    for bad in ("all", "10.0.0.0/33", "fe80::1%eth0"):
        with pytest.raises(ValueError):
            sync.subject(bad)
    assert sync.list_name('Uffici "A" $x\\y\n') == "Uffici _A_ _x_y_"
    assert sync.list_name("") == "access-list"
    assert sync.htpasswd_field_ok("$2b$12$x") and not sync.htpasswd_field_ok("a:b")
    assert not sync.htpasswd_field_ok("a\x85b") and not sync.htpasswd_field_ok("")


def test_acl_spec():
    spec = sync.acl_spec(_acl(auths=[NS(username="ann", password_hash="$2b$12$abc"),
                                     NS(username="bad:user", password_hash="h")],
                              rules=[NS(action="deny", subject="10.9.0.1", order=2),
                                     NS(action="allow", subject="10.0.0.0/255.0.0.0", order=1),
                                     NS(action="allow", subject="nonsense", order=3),
                                     NS(action="drop", subject="10.0.0.1", order=4)]))
    assert spec == {
        "id": str(ACL_ID), "name": "office", "satisfy_any": True, "pass_auth": False,
        "users": [{"username": "ann", "hash": "$2b$12$abc"}],
        "rules": [{"action": "allow", "subject": "10.0.0.0/8"}, {"action": "deny", "subject": "10.9.0.1"}],
    }


def test_host_spec():
    spec = sync.host_spec(_host(), set())
    assert spec == {
        "id": "0f8fad5b-d9cb-469f-a165-70867728950e", "domains": ["app.example.com", "www.example.com"],
        "scheme": "http", "forward_host": "10.0.0.5", "forward_port": 8080, "certificate": False,
        "force_https": False, "http2": True, "block_exploits": True, "caching": False, "websockets": True,
        "custom": "client_max_body_size 5m;",
    }
    # a certificate row with its files; an access list
    spec = sync.host_spec(_host(certificate=NS(cert_path="/etc/letsencrypt/live/x/fullchain.pem"),
                                access_list_id=ACL_ID), {str(ACL_ID)})
    assert spec["certificate"] is True and spec["access_list"] == str(ACL_ID)
    # a custom configuration that fails the check is dropped, the host stays
    assert sync.host_spec(_host(custom_nginx_config="} server {"), set())["custom"] == ""
    # a bad domain is left out, the others stay
    spec = sync.host_spec(_host(domains=[NS(domain="ok.example.com"), NS(domain="bad domain")]), set())
    assert spec["domains"] == ["ok.example.com"]


@pytest.mark.parametrize("kw", [
    {"domains": [NS(domain="nodot")]},
    {"forward_scheme": "ftp"},
    {"forward_host": "a b"},
    {"forward_port": 0},
    {"forward_port": 70000},
    {"access_list_id": ACL_ID},          # its list left out: never served unprotected
])
def test_host_spec_refuses(kw):
    with pytest.raises(ValueError):
        sync.host_spec(_host(**kw), set())


def test_message():
    assert sync.message({"changed": ["x"]}) == (True, "Configurazione applicata")
    assert sync.message({"error": "nginx refused"}) == (False, "nginx refused")
    assert sync.message(None)[0] is False


def test_mock_madmind_proxy():
    from core.madmind.client import MockMadmindClient

    m = MockMadmindClient()
    config = {"running": True, "hosts": [sync.host_spec(_host(), set())], "access_lists": [sync.acl_spec(_acl())]}
    r = asyncio.run(m.call("proxy_apply", config))
    assert r["started"] and r["changed"]
    assert asyncio.run(m.call("proxy_status"))["active"] is True
    r = asyncio.run(m.call("proxy_apply", config))
    assert not r["changed"] and not r["reloaded"]
    assert asyncio.run(m.call("proxy_check", config)) == {"errors": []}
    assert asyncio.run(m.call("proxy_apply", {**config, "running": False}))["stopped"]


# -- Certificates, ports and the conflict sentinel (2.35.0) ------------------------------

class Rows:
    """A session with the certificate rows (or the DNAT rules) only."""

    def __init__(self, rows):
        self.rows, self.commits = rows, 0

    async def execute(self, _):
        return NS(scalars=lambda: NS(all=lambda: self.rows))

    async def commit(self):
        self.commits += 1


@pytest.fixture
def mock(monkeypatch, tmp_path):
    from config import get_settings
    m = MockMadmindClient()
    monkeypatch.setattr(sync, "get_client", lambda: m)
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    monkeypatch.setattr(service, "_OLD_SENTINEL", tmp_path / "old")
    return m


def test_certificate_issued_renewed_revoked(mock):
    host = _host().id

    async def run():
        end = await sync.issue_certificate(host, ["a.lab", "b.lab", "a.lab"])
        assert end.tzinfo and mock.certificates == {str(host): int(end.timestamp())}
        rows = Rows([NS(host_id=host, expires_at=None), NS(host_id=ACL_ID, expires_at=None)])
        assert await sync.refresh_expiry(rows) == 1 and rows.rows[0].expires_at == end
        assert rows.rows[1].expires_at is None
        assert await sync.refresh_expiry(rows) == 0 and rows.commits == 1
        # renewed by certbot's own timer
        mock.certificates[str(host)] += 86400
        assert await sync.refresh_expiry(rows) == 1 and (rows.rows[0].expires_at - end).days == 1
        assert await sync.revoke_certificate(host) is None and not mock.certificates
        with pytest.raises(sync.ProxySyncError):
            await sync.issue_certificate(host, [])
    asyncio.run(run())
    assert sync.certificate_files(host)[1] == f"/etc/letsencrypt/live/madmin-{host}/privkey.pem"


def test_restored_certificate_issued_again(mock, monkeypatch):
    """certbot does not renew one that came from a backup: close to its end
    it is asked for here, and one refused does not stop the others."""
    import time

    def host(hid, **kw):
        return _host(id=hid, name=str(hid), domains=[NS(domain="a.lab"), NS(domain="b.lab")],
                     certificate=NS(expires_at=None, cert_path="x"), **kw)
    near, far, own, refused = (host(uuid.UUID(int=n)) for n in range(1, 5))
    soon, late = int(time.time()) + 5 * 86400, int(time.time()) + 60 * 86400
    mock.certificates = {str(near.id): soon, str(far.id): late, str(own.id): soon, str(refused.id): soon}
    mock.not_renewed = {str(near.id), str(far.id), str(refused.id)}
    real, applied = sync.issue_certificate, []

    async def issue(hid, domains):
        if hid == refused.id:
            raise sync.ProxySyncError("challenge failed")
        return await real(hid, domains)

    async def apply(_session):
        applied.append(1)

    class Session(Rows):
        async def refresh(self, _):
            pass
    monkeypatch.setattr(sync, "issue_certificate", issue)
    monkeypatch.setattr(sync, "apply", apply)
    assert asyncio.run(sync.renew_restored(Session([refused, near, far, own]))) == 1
    assert applied == [1] and mock.not_renewed == {str(far.id), str(refused.id)}
    cert = near.certificate
    assert (cert.domain, cert.san_domains) == ("a.lab", ["b.lab"]) and cert.expires_at > sync.utcnow()
    assert own.certificate.expires_at is None


def test_preflight(mock, monkeypatch):
    check = lambda rules=(): asyncio.run(service.preflight_check(Rows(list(rules))))  # noqa: E731
    assert check() == {"ok": True, "conflicts": [], "warnings": []}
    mock.listeners = {"nginx": [{"port": 443, "by": "/etc/nginx/x.conf"}], "processes": [{"port": 80, "by": ""}]}
    out = check([NS(id=1, port="80:90", to_destination="10.0.0.2")])
    assert not out["ok"] and [c["type"] for c in out["conflicts"]] == ["firewall_dnat", "nginx_listen"]
    assert "443" in out["conflicts"][1]["detail"] and [w["type"] for w in out["warnings"]] == ["process_listen"]

    async def down(*_a, **_k):
        raise MadmindError("failed", "no unit")
    monkeypatch.setattr(mock, "call", down)
    out = check()
    assert out["ok"] and out["warnings"][0]["type"] == "madmind"


def test_sentinel(mock, tmp_path):
    assert service.is_blocked() == (False, "")
    service.write_sentinel("port 80")
    assert service.is_blocked() == (True, "port 80")
    service.clear_sentinel()
    service.clear_sentinel()
    assert service.is_blocked() == (False, "")
    # noted by a version before 2.35.0
    (tmp_path / "old").write_text("busy")
    assert service.is_blocked() == (True, "busy")


def test_local_addresses():
    from modules.reverseproxy.router import _local_addresses
    addrs = _local_addresses()
    assert "127.0.0.1" in addrs
    for a in addrs:
        assert "%" not in a and ipaddress.ip_address(a)     # no MAC address
