"""MADMIN installed by scripts/setup-madmin.sh on a clean Ubuntu 26.04
(.github/workflows/e2e.yml). The tests run in file order: install checks,
API smoke, firewall, modules (activate, restart, smoke again), restart.

The workflow turns DEBUG on after the install so that /api/openapi.json
lists every route the running instance serves.
"""
import time

import pytest

from madmin_client import login, request, restart_madmin, sh, wait_healthy

MODULES = ["dns", "dhcp", "wireguard", "openvpn", "strongswan", "reverseproxy"]

# GETs that stream, download or change state, or need a live peer
SKIP_PARTS = ("stream", "download", "export", "logout", "/qr", "/ws", "/manager-ticket")


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


# 400 by design on a fresh install (nothing configured yet)
EXPECTED_4XX = {"/api/backup/remote/list"}


def get_paths(spec=None):
    """GET routes needing no path or required query parameter."""
    if spec is None:
        status, spec = request("GET", "/api/openapi.json")
        assert status == 200, "DEBUG must be on for the e2e run (openapi.json)"
    return sorted(
        path for path, ops in spec["paths"].items()
        if "get" in ops and "{" not in path and not any(s in path for s in SKIP_PARTS)
        and not any(p.get("required") for p in ops["get"].get("parameters", []))
    )


def smoke(token):
    paths = get_paths()
    failures = []
    for path in paths:
        status, out = request("GET", path, token=token)
        if status >= 400 and not (path in EXPECTED_4XX and status < 500):
            failures.append(f"{status} {path}: {str(out)[:200]}")
    assert not failures, f"{len(failures)}/{len(paths)} GETs failed:\n" + "\n".join(failures)
    return paths


# -- install ---------------------------------------------------------------

@pytest.mark.parametrize("unit", ["madmin", "nginx", "postgresql"])
def test_unit_active(unit):
    assert sh("systemctl", "is-active", unit, check=False).stdout.strip() == "active"


def test_health():
    wait_healthy(timeout=30)


def test_login_refuses_wrong_password():
    status, _ = request("POST", "/api/auth/token", {"username": "admin", "password": "Wrong-pass1!"}, form=True)
    assert status in (400, 401)


def test_api_requires_token():
    status, _ = request("GET", "/api/auth/me")
    assert status == 401


def test_init_closed_after_install():
    status, _ = request("POST", "/api/auth/init", {"username": "x2", "password": "Another-pass1!"})
    assert status >= 400


def test_smoke_core(token):
    assert len(smoke(token)) > 30


# -- firewall --------------------------------------------------------------

def test_firewall_apply(token):
    status, out = request("POST", "/api/firewall/apply", token=token)
    assert status == 200, out
    rules = sh("iptables", "-S", "MADMIN_INPUT").stdout
    assert "7443" in rules, rules


def test_firewall_object_and_policy(token):
    status, obj = request("POST", "/api/firewall/addresses",
                          {"name": "e2e-lan", "type": "cidr", "value": "10.66.0.0/24"}, token=token)
    assert status in (200, 201), obj
    status, rule = request("POST", "/api/firewall/rules", {
        "table_name": "filter", "chain": "FORWARD", "action": "ACCEPT",
        "comment": "e2e", "protocol": "tcp", "port": "443",
        "source": None, "source_refs": [{"object_id": obj["id"]}],
        "destination": None, "destination_refs": [],
        "enabled": True,
    }, token=token)
    assert status in (200, 201), rule
    status, out = request("POST", "/api/firewall/apply", token=token)
    assert status == 200, out
    saved = sh("iptables-save", "-t", "filter").stdout
    assert "443" in saved and "match-set" in saved, saved[-2000:]
    status, out = request("GET", "/api/firewall/preview", token=token)
    assert status == 200 and out["tables"], out
    request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    request("DELETE", f"/api/firewall/addresses/{obj['id']}", token=token)


# -- modules ---------------------------------------------------------------

@pytest.mark.parametrize("module_id", MODULES)
def test_activate_module(token, module_id):
    status, out = request("POST", f"/api/modules/{module_id}/activate", token=token, timeout=900)
    assert status == 200, f"{module_id}: {out}"


def test_restart_loads_modules():
    restart_madmin()
    paths = get_paths()
    for module_id in MODULES:
        assert any(p.startswith(f"/api/modules/{module_id}/") for p in paths), module_id


def test_smoke_with_modules():
    assert len(smoke(login())) > 50


def test_restart_keeps_firewall():
    before = sh("iptables", "-S", "MADMIN_INPUT").stdout
    restart_madmin()
    time.sleep(2)
    assert sh("iptables", "-S", "MADMIN_INPUT").stdout == before
