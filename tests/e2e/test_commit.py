"""Commit-confirm (2.12.0): a change to management access (INPUT here) is
loaded on trial; madmind keeps the last confirmed ruleset as boot copy and
loads it again unless the change is confirmed in time. The database follows:
the change is undone there too. A FORWARD change is applied at once.

The confirm timeout is shortened for these tests and restored after.
"""
import time

import pytest

from madmin_client import login, request, restart_madmin, sh, wait_for

ENV = "/opt/madmin/etc/madmin.env"
STATE = "/var/lib/madmind/firewall.nft"
TIMEOUT = 20


@pytest.fixture(scope="module", autouse=True)
def short_timeout():
    sh("sed", "-i", "/^FIREWALL_CONFIRM_TIMEOUT=/d", ENV)
    sh("sh", "-c", f"echo FIREWALL_CONFIRM_TIMEOUT={TIMEOUT} >> {ENV}")
    restart_madmin()
    yield
    sh("sed", "-i", "/^FIREWALL_CONFIRM_TIMEOUT=/d", ENV)
    restart_madmin()


@pytest.fixture
def token():
    return login()


def commit_state(token):
    status, out = request("GET", "/api/firewall/commit", token=token)
    assert status == 200, out
    return out


def listing():
    return sh("nft", "list", "table", "inet", "madmin").stdout


def boot_copy():
    return sh("cat", STATE).stdout


def add_input(token, port):
    status, rule = request("POST", "/api/firewall/rules", {
        "table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp",
        "port": str(port), "comment": f"e2e-commit-{port}", "enabled": True,
    }, token=token)
    assert status in (200, 201), rule
    return rule


def input_comments(token):
    status, rules = request("GET", "/api/firewall/rules?chain=INPUT", token=token)
    assert status == 200, rules
    return {r.get("comment") for r in rules}


def versions(token, limit=5):
    status, out = request("GET", f"/api/config/versions?limit={limit}", token=token)
    assert status == 200, out
    return out["items"]


def confirm(token):
    status, out = request("POST", "/api/firewall/commit/confirm", token=token)
    assert status == 200, out
    return out


def test_forward_change_applies_at_once(token):
    status, rule = request("POST", "/api/firewall/rules", {
        "table_name": "filter", "chain": "FORWARD", "action": "ACCEPT", "protocol": "tcp",
        "port": "9400", "comment": "e2e-commit-fwd", "enabled": True,
    }, token=token)
    assert status in (200, 201), rule
    try:
        assert not commit_state(token)["pending"]
        assert "dport 9400" in boot_copy()
        assert versions(token, 1)[0]["status"] == "confirmed"
    finally:
        request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)


def test_confirm_keeps_the_change(token):
    rule = add_input(token, 9401)
    state = commit_state(token)
    assert state["pending"] and 0 < state["remaining"] <= TIMEOUT, state
    assert state["versions"] and state["versions"][-1]["author"] == "admin", state
    assert "dport 9401" in listing()
    assert "dport 9401" not in boot_copy(), "boot copy must stay the confirmed ruleset"
    assert versions(token, 1)[0]["status"] == "pending"

    assert confirm(token)["outcome"] == "confirmed"
    assert not commit_state(token)["pending"]
    assert "dport 9401" in boot_copy()
    assert versions(token, 1)[0]["status"] == "confirmed"

    request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    confirm(token)
    assert "dport 9401" not in listing()


def test_rollback_on_request(token):
    add_input(token, 9402)
    assert commit_state(token)["pending"]
    status, out = request("POST", "/api/firewall/commit/rollback", token=token)
    assert status == 200 and out["outcome"] == "rolled_back", out
    assert "dport 9402" not in listing()
    assert "e2e-commit-9402" not in input_comments(token), "database restored too"
    latest, undone = versions(token, 2)
    assert latest["kind"] == "rollback" and latest["status"] == "confirmed", latest
    assert undone["status"] == "rolled_back", undone
    state = commit_state(token)
    assert not state["pending"] and state["last_commit"]["reason"] == "request", state


def test_rollback_on_timeout(token):
    """Nobody confirms: madmind loads the confirmed ruleset by itself, the
    backend writes the confirmed configuration back to the database."""
    add_input(token, 9403)
    assert "dport 9403" in listing()
    wait_for(lambda: "dport 9403" not in listing(), timeout=TIMEOUT + 15, what="ruleset rolled back")
    wait_for(lambda: "e2e-commit-9403" not in input_comments(token), timeout=20, what="database rolled back")
    state = commit_state(token)
    assert not state["pending"] and state["last_commit"]["outcome"] == "rolled_back", state
    assert state["last_commit"]["reason"] == "timeout", state


def test_restart_while_pending_rolls_back(token):
    """madmind is PartOf madmin: restarting the service (an update does)
    ends the trial with the confirmed ruleset, and the database follows."""
    add_input(token, 9404)
    restart_madmin()
    token = login()
    state = commit_state(token)
    assert not state["pending"], state
    assert state["last_commit"] == {**state["last_commit"], "outcome": "rolled_back", "reason": "restart"}, state
    assert "dport 9404" not in listing()
    assert "e2e-commit-9404" not in input_comments(token)
    assert versions(token, 1)[0]["kind"] == "rollback"


def test_change_refused_while_db_unsettled_then_allowed(token):
    """Right after an expiry a load must not make the unconfirmed state the
    confirmed one: either refused (settling) or done on the restored rules."""
    add_input(token, 9405)
    wait_for(lambda: "dport 9405" not in listing(), timeout=TIMEOUT + 15, what="ruleset rolled back")
    wait_for(lambda: not commit_state(token)["pending"], timeout=20, what="settled")
    time.sleep(3)
    status, out = request("POST", "/api/firewall/apply", token=token)
    assert status == 200, out
    assert "dport 9405" not in listing()
    assert "e2e-commit-9405" not in input_comments(token)


def test_restore_version(token):
    base = next(v for v in versions(token, 20) if v["status"] == "confirmed")["number"]
    rule = add_input(token, 9406)
    # while a change waits, a restore is refused
    status, out = request("POST", f"/api/config/versions/{base}/restore", token=token)
    assert status == 409, out
    confirm(token)
    status, out = request("POST", f"/api/config/versions/{base}/restore", token=token)
    assert status == 200 and out["restored"] == base, out
    # removing an INPUT rule changes management access: on trial too
    assert commit_state(token)["pending"]
    confirm(token)
    assert "e2e-commit-9406" not in input_comments(token)
    assert "dport 9406" not in listing()
    latest = versions(token, 1)[0]
    assert latest["kind"] == "rollback" and latest["status"] == "confirmed", latest
    status, _ = request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    assert status in (200, 204, 404)
