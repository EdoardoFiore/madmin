"""Events (2.28.0) on the installed system: madmind records what it sees
(its start, an interface going down, the firewall changed from outside) and
the backend stores it; user actions are recorded too; retention and syslog
categories are settings."""
import pytest

from madmin_client import USER, login, request, sh, wait_for, wait_healthy


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def _events(token, **filters):
    q = "&".join(f"{k}={v}" for k, v in filters.items())
    status, out = request("GET", f"/api/logs/events?per_page=200&{q}", token=token)
    assert status == 200, out
    return out["items"]


def test_madmind_start_recorded(token):
    found = wait_for(lambda: _events(token, kind="madmind.started"), timeout=60, what="madmind.started event")
    e = found[0]
    assert e["source"] == "madmind" and e["category"] == "system" and e["data"]["version"]
    assert _events(token, kind="madmin.started"), "MADMIN's own start"


def test_login_failure_recorded(token):
    status, _ = request("POST", "/api/auth/token", {"username": USER, "password": "Wrong-pass1!"}, form=True)
    assert status in (400, 401)
    found = wait_for(lambda: [e for e in _events(token, kind="auth.login_failed") if e["actor"] == USER],
                     timeout=20, what="auth.login_failed event")
    assert found[0]["category"] == "user" and found[0]["level"] == "warning" and found[0]["client_ip"]


def test_interface_down_recorded(token):
    sh("ip", "link", "del", "e2eev0", check=False)
    sh("ip", "link", "add", "e2eev0", "type", "veth", "peer", "name", "e2eev1")
    try:
        sh("ip", "link", "set", "e2eev0", "up")
        sh("ip", "link", "set", "e2eev1", "up")
        # madmind takes its picture every 10 s: the interface must be seen up first
        wait_for(lambda: "state UP" in sh("ip", "link", "show", "e2eev0").stdout, timeout=10, what="veth up")
        import time
        time.sleep(12)
        sh("ip", "link", "set", "e2eev1", "down")

        def down():
            return [e for e in _events(token, kind="net.link_down") if e["object"] == "e2eev0"]
        found = wait_for(down, timeout=40, what="net.link_down event for e2eev0")
        assert found[0]["level"] == "warning" and found[0]["data"]["interface"] == "e2eev0"
    finally:
        sh("ip", "link", "del", "e2eev0", check=False)


def test_firewall_drift_recorded(token):
    before = len(_events(token, kind="firewall.repaired"))
    sh("nft", "add", "chain", "inet", "madmin", "e2e_drift")
    try:
        wait_for(lambda: len(_events(token, kind="firewall.repaired")) > before, timeout=60,
                 what="firewall.repaired event")
        assert "e2e_drift" not in sh("nft", "list", "table", "inet", "madmin").stdout
    finally:
        sh("nft", "delete", "chain", "inet", "madmin", "e2e_drift", check=False)


def test_filters_facets_and_settings(token):
    status, facets = request("GET", "/api/logs/events/facets", token=token)
    assert status == 200 and "madmind.started" in facets["kinds"]
    assert all(e["level"] in ("warning", "error") for e in _events(token, level="warning"))
    assert all(e["category"] == "user" for e in _events(token, category="user"))
    status, out = request("GET", "/api/logs/events?category=nope", token=token)
    assert status == 400

    status, s = request("GET", "/api/logs/events/settings", token=token)
    assert status == 200 and s["retention_days"] == {"user": 365, "system": 180, "module": 30}
    status, out = request("PATCH", "/api/logs/events/settings",
                          {"retention_days": {"module": 7}, "syslog_categories": ["user"]}, token=token)
    assert status == 200 and out["retention_days"]["module"] == 7 and out["syslog_categories"] == ["user"], out
    status, out = request("PATCH", "/api/logs/events/settings", {"retention_days": {"module": 0}}, token=token)
    assert status == 400
    status, out = request("PATCH", "/api/logs/events/settings",
                          {"retention_days": {"module": 30}, "syslog_categories": ["user", "system", "module"]},
                          token=token)
    assert status == 200, out
    assert wait_for(lambda: _events(token, kind="events.settings_changed"), timeout=20, what="settings event")
    assert request("GET", "/api/logs/events")[0] == 401
