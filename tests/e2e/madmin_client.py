"""Small client for a MADMIN installed on this machine (e2e and frontend tests).

Standard library only: the tests run from a plain venv beside the install.
MADMIN_URL defaults to the nginx front (https://localhost:7443, self-signed).
"""
import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("MADMIN_URL", "https://localhost:7443").rstrip("/")
USER = os.environ.get("MADMIN_E2E_USER", "admin")
PASSWORD = os.environ.get("MADMIN_E2E_PASSWORD", "")
_CTX = ssl._create_unverified_context()  # the install's self-signed certificate


def request(method, path, body=None, token=None, form=False, timeout=120):
    headers = {}
    data = None
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        status = e.code
    try:
        payload = json.loads(raw) if raw else None
    except ValueError:
        payload = raw.decode(errors="replace")
    return status, payload


def upload(path, field, filename, content: bytes, token=None, timeout=120):
    """POST one file as multipart/form-data."""
    boundary = "----madmin-e2e-boundary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def login(username=USER, password=PASSWORD):
    status, out = request("POST", "/api/auth/token", {"username": username, "password": password}, form=True)
    assert status == 200, f"login {status}: {out}"
    return out["access_token"]


def wait_healthy(timeout=180):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, out = request("GET", "/api/health", timeout=5)
            if status == 200:
                return out
            last = (status, out)
        except OSError as e:
            last = e
        time.sleep(2)
    raise AssertionError(f"MADMIN not healthy after {timeout}s: {last}")


def sh(*cmd, check=True):
    """Run a command as root (the CI runner has passwordless sudo)."""
    res = subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True)
    if check and res.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} -> {res.returncode}\n{res.stdout}\n{res.stderr}")
    return res


def restart_madmin():
    sh("systemctl", "restart", "madmin")
    time.sleep(2)
    return wait_healthy()


def wait_for(check, timeout=60, interval=1.0, what="condition"):
    """check() until it returns a truthy value; that value."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = check()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"{what} not reached within {timeout}s (last: {last!r})")


_confirm_token = {}


def confirm_pending():
    """Confirm a firewall change left on trial (commit-confirm, 2.12.0)."""
    for _ in range(2):
        tok = _confirm_token.get("t") or login()
        _confirm_token["t"] = tok
        status, out = request("GET", "/api/firewall/commit", token=tok)
        if status == 401:
            _confirm_token.clear()
            continue
        if status == 200 and out.get("pending"):
            request("POST", "/api/firewall/commit/confirm", token=tok)
        return
