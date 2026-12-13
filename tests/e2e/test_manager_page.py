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


def _put_chunk(token, upload_id, offset, data: bytes):
    """multipart/form-data by hand: offset + chunk."""
    import urllib.error
    import urllib.request
    from madmin_client import BASE, _CTX
    b = "----madmin-e2e"
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"offset\"\r\n\r\n{offset}\r\n"
            f"--{b}\r\nContent-Disposition: form-data; name=\"chunk\"; filename=\"chunk\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{b}--\r\n".encode()
    req = urllib.request.Request(f"{BASE}/api/manager/updates/upload/{upload_id}", data=body, method="PUT",
                                 headers={"Authorization": f"Bearer {token}",
                                          "Content-Type": f"multipart/form-data; boundary={b}"})
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=60) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def test_updates_without_a_repository(token):
    status, out = request("GET", "/api/manager", token=token)
    assert status == 200 and out["autoupdate"] == {"planned": None, "eol": None, "repository": None,
                                                    "available": None}, out
    assert out["custom_repo"] is None
    status, out = request("GET", "/api/manager/updates", token=token)
    assert status == 200, out
    assert out["source"] is None and out["auto"]["enabled"] is False and out["local"] is None
    assert out["auto"]["planned"] is None and out["auto"]["eol"] is None
    status, out = request("POST", "/api/manager/updates/install",
                          {"release_id": "2.99.0+abc", "password": PASSWORD}, token=token)
    assert status == 409, out
    status, _ = request("POST", "/api/manager/updates/install", {"release_id": "../x", "password": PASSWORD},
                        token=token)
    assert status == 422
    status, out = request("POST", "/api/manager/updates/postpone", {"password": PASSWORD}, token=token)
    assert status == 409, out


def test_custom_repository_is_tried_before_it_is_saved(token):
    """A standalone instance chooses its repository: https only, reachable,
    with an index signed by a trusted key; nothing kept otherwise."""
    body = {"url": "http://repo.example/repo", "check": "notify", "password": PASSWORD}
    status, out = request("PUT", "/api/manager/repository", body, token=token)
    assert status == 400 and "https" in out["detail"], out
    status, _ = request("PUT", "/api/manager/repository", {**body, "check": "always"}, token=token)
    assert status == 422
    status, out = request("PUT", "/api/manager/repository",
                          {**body, "url": "https://127.0.0.1:1/repo", "ca_pem": "not a certificate"}, token=token)
    assert status == 400 and "CA" in out["detail"], out
    status, out = request("PUT", "/api/manager/repository", {**body, "url": "https://127.0.0.1:1/repo"}, token=token)
    assert status == 400 and "raggiungibile" in out["detail"], out
    assert request("GET", "/api/manager", token=token)[1]["custom_repo"] is None
    status, out = request("POST", "/api/manager/repository/remove", {"password": PASSWORD}, token=token)
    assert status == 409, out


def test_upload_of_something_else_is_refused(token):
    status, _ = request("POST", "/api/manager/updates/upload", {"size": 0, "password": PASSWORD}, token=token)
    assert status == 422
    status, up = request("POST", "/api/manager/updates/upload", {"size": 10, "password": PASSWORD}, token=token)
    assert status == 200 and up["chunk"] <= 4 * 1024 * 1024, up
    base = f"/api/manager/updates/upload/{up['upload_id']}"
    assert request("POST", f"{base}/install", {}, token=token)[0] == 409        # incomplete
    assert _put_chunk(token, up["upload_id"], 3, b"0123456789") == 409           # out of sequence
    assert _put_chunk(token, up["upload_id"], 0, b"0123456789") == 200
    assert _put_chunk(token, up["upload_id"], 10, b"x") == 400                   # beyond the size
    status, out = request("POST", f"{base}/install", {}, token=token)
    assert status == 400 and "release" in out["detail"], out                     # not a .release
    assert request("DELETE", base, token=token)[0] == 404                        # already dropped
    assert _put_chunk(token, "nope", 0, b"x") == 404
