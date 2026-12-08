"""Reverse proxy through madmind (2.25.0): hosts and access lists from the
rows, every value checked as madmind-api's revproxy.rs checks it."""
import asyncio
import uuid
from types import SimpleNamespace as NS

import pytest

from modules.reverseproxy import sync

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
