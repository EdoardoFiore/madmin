"""The manager's API in Settings (/api/manager, 2.44.0; card in Settings since 2.45.0) on an instance not connected
to a manager: what it says, what it refuses. The consent and the restore
with a real manager are checked on the test VMs (madmin-manager CI plays the
manager side with a fake agent)."""
import pytest

from madmin_client import PASSWORD, login, request, wait_healthy


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def test_status_without_a_manager(token):
    status, out = request("GET", "/api/manager", token=token)
    assert status == 200, out
    assert out["enrolled"] is False and out["instance_id"] is None
    sup = out["support"]
    assert sup["consent"] is None and sup["request"] is None
    assert sup["standing"]["ui"] is False and sup["standing"]["ssh"] is False
    assert sup["consent_hours_max"] == 24


def test_no_menu_entry(token):
    # In Settings since 2.45.0, not a page of its own
    status, out = request("GET", "/api/ui/menu", token=token)
    assert status == 200 and "#manager" not in [i["route"] for i in out["core"]]


def test_needs_a_login():
    assert request("GET", "/api/manager")[0] == 401
    assert request("POST", "/api/manager/support/consent", {"ui": True, "hours": 1, "password": "x"})[0] == 401


def test_nothing_to_allow_without_a_manager(token):
    status, out = request("POST", "/api/manager/support/consent",
                          {"ui": True, "ssh": False, "hours": 2, "password": PASSWORD}, token=token)
    assert status == 409, out
    status, out = request("PUT", "/api/manager/support/standing", {"ui": True, "password": PASSWORD}, token=token)
    assert status == 409, out
    status, out, *_ = request("GET", "/api/manager/backups", token=token)
    assert status == 200 and out == [], out      # nothing to list without a manager


def test_consent_limits(token):
    status, _ = request("POST", "/api/manager/support/consent",
                        {"ui": True, "hours": 1, "reason": "x" * 501, "password": PASSWORD}, token=token)
    assert status == 422
    for hours in (0, 25):
        status, _ = request("POST", "/api/manager/support/consent",
                            {"ui": True, "hours": hours, "password": PASSWORD}, token=token)
        assert status == 422


def test_withdraw_and_reject_always_work(token):
    # Taking access back never needs the password, enrolled or not
    status, out = request("POST", "/api/manager/support/consent/withdraw", {}, token=token)
    assert status == 200 and out["support"]["consent"] is None
    status, out = request("POST", "/api/manager/support/requests/req-1/reject", {}, token=token)
    assert status == 200, out


def test_link_mode_and_leaving_need_a_manager(token):
    status, out = request("GET", "/api/manager", token=token)
    assert out["mode"] == "managed" and out["repo"] is None and out["licenses"] == {}
    status, out = request("PUT", "/api/manager/mode", {"mode": "presence"}, token=token)
    assert status == 409, out
    status, _ = request("PUT", "/api/manager/mode", {"mode": "everything"}, token=token)
    assert status == 422
    status, out = request("POST", "/api/manager/disconnect", {"keep_repo": True, "password": PASSWORD}, token=token)
    assert status == 409, out
    status, out = request("POST", "/api/manager/repo/forget", {"password": PASSWORD}, token=token)
    assert status == 409, out
