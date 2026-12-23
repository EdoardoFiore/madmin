"""The installer options of automations: -f, -l, -w (.github/workflows/e2e.yml,
job provisioning). SCENARIO: auto = -f -l -w with ens19; list = -l lan-a,lan-b,
addressed only after the install; missing = an interface that is not there.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "e2e"))

from madmin_client import PASSWORD, USER, request, restart_madmin, sh, wait_for, wait_healthy  # noqa: E402

SCENARIO = os.environ["SCENARIO"]
NEW_PASSWORD = "Changed-Madmin-2026!"
LOG = Path("/tmp/install.log").read_text(errors="replace")
only = lambda *names: pytest.mark.skipif(SCENARIO not in names, reason=f"only {names}")  # noqa: E731
_session = {}


def sign_in(password):
    return request("POST", "/api/auth/token", {"username": USER, "password": password}, form=True)


@pytest.fixture(scope="module")
def token():
    """The first login; with -f through the forced password change."""
    if _session:
        return _session["token"]
    wait_healthy()
    status, out = sign_in(PASSWORD)
    assert status == 200, out
    if out["token_type"] == "password_change_required":
        _session["forced"] = True
        pending = out["access_token"]
        # until then the token opens nothing else
        assert request("GET", "/api/auth/me", token=pending)[0] in (401, 403)
        assert request("POST", "/api/auth/token/password-change", {"new_password": PASSWORD}, token=pending)[0] == 400
        status, out = request("POST", "/api/auth/token/password-change", {"new_password": NEW_PASSWORD}, token=pending)
        assert status == 200 and out["token_type"] == "bearer", out
    _session["token"] = out["access_token"]
    return _session["token"]


def wan():
    return json.loads(sh("ip", "-j", "route", "show", "default").stdout)[0]["dev"]


def lease(dev, attempts=6):
    """The client behind `dev` configures itself by DHCP; what it was given."""
    script = "/tmp/udhcpc.sh"
    Path(script).write_text(
        '#!/bin/sh\n[ "$1" = bound ] || exit 0\nip addr flush dev $interface\nip addr add $ip/$mask dev $interface\n'
        'ip route replace default via $router\necho "GOT ip=$ip mask=$mask router=$router dns=$dns"\n')
    os.chmod(script, 0o755)
    out = sh("ip", "netns", "exec", f"c-{dev}", "busybox", "udhcpc", "-i", "eth0", "-n", "-q", "-f",
             "-t", str(attempts), "-T", "2", "-s", script, check=False)
    m = re.search(r"GOT ip=(\S+) mask=(\S+) router=(\S*) dns=(.*)", out.stdout + out.stderr)
    return m and dict(zip(("ip", "mask", "router", "dns"), m.groups()))


def browses(dev):
    """The client opens a connection to the Internet through this machine."""
    return sh("ip", "netns", "exec", f"c-{dev}", "curl", "-s", "-o", "/dev/null", "--max-time", "10", "-w",
              "%{http_code}", "http://1.1.1.1/", check=False).stdout.strip() not in ("", "000")


def resolves(dev=None):
    """A name asked over UDP to the servers the DHCP gives; from the client
    behind `dev`, or from this machine."""
    inside = ["ip", "netns", "exec", f"c-{dev}"] if dev else []
    return [s for s in ("8.8.8.8", "1.1.1.1")
            if sh(*inside, "timeout", "8", "busybox", "nslookup", "github.com", s, check=False).returncode == 0]


def managed(token):
    return request("GET", "/api/provisioning/managed-lan", token=token)[1]


def try_to_change(token, dev):
    path = f"/api/network/interfaces/{dev}/config"
    return (request("POST", path, {"interface": dev, "dhcp4": True}, token=token)[0],
            request("DELETE", path, token=token)[0])


def test_installer_completed():
    assert "INSTALLATION COMPLETED" in LOG
    for bad in ("Could not enable", "provisioning failed", "not confirmed", "JWT unavailable", "rules failed"):
        assert bad not in LOG, bad


def test_password_change(token):
    """-f: asked at the first login, once. Not asked without it."""
    forced = SCENARIO != "missing"
    assert bool(_session.get("forced")) is forced
    assert ("Forced password change enabled" in LOG) is forced
    status, me = request("GET", "/api/auth/me", token=token)
    assert status == 200 and me["is_superuser"], me
    if forced:
        assert sign_in(PASSWORD)[0] == 401
        assert sign_in(NEW_PASSWORD)[1]["token_type"] == "bearer"


@only("missing")
def test_unknown_option_is_said():
    assert "Unknown option ignored: -flw" in LOG


@only("missing")
def test_nothing_half_configured(token):
    """An interface that is not there: said, and the install goes on without the LAN."""
    assert "Managed LAN NOT configured" in LOG and "nosuch0" in LOG
    state = managed(token)
    assert state["enabled"] is False and state["locked_interfaces"] == []
    modules = request("GET", "/api/modules/available", token=token)[1]
    assert not [m for m in modules if m["id"] == "dhcp" and m["enabled"]]
    assert request("GET", "/api/settings/system", token=token)[1]["wan_protection_enabled"] is False


@only("auto", "list")
def test_wan_is_read_only(token):
    """-w: the WAN is not changed from the panel, and the option is not turned off from it."""
    assert "WAN protection enabled" in LOG
    assert try_to_change(token, wan()) == (403, 403)
    request("PATCH", "/api/settings/system", {"wan_protection_enabled": False}, token=token)
    assert request("GET", "/api/settings/system", token=token)[1]["wan_protection_enabled"] is True
    assert try_to_change(token, wan()) == (403, 403)


@only("auto", "list")
def test_lan_interfaces_are_read_only(token):
    expected = {"auto": ["ens19"], "list": ["lan-a", "lan-b"]}[SCENARIO]
    state = managed(token)
    assert state["enabled"] and state["interface"] == expected[0] and state["locked_interfaces"] == expected, state
    for dev in expected:
        assert try_to_change(token, dev) == (403, 403), dev


@only("auto", "list")
def test_firewall_is_not_on_trial(token):
    """The installer confirmed its changes: nothing is undone two minutes later."""
    assert not request("GET", "/api/firewall/commit", token=token)[1].get("pending")
    rules = request("GET", "/api/firewall/rules", token=token)[1]
    mine = [r for r in rules if r.get("comment") == "MADMIN_MANAGED_LAN_NAT"]
    assert len(mine) == 1 and mine[0]["policy_nat"] and mine[0]["out_interface"] == wan(), mine
    assert request("DELETE", f"/api/firewall/rules/{mine[0]['id']}", token=token)[0] == 403


@only("list")
def test_address_given_after_the_install(token):
    """No address yet: no DHCP. It is served from the start that finds one."""
    assert not request("GET", "/api/modules/dhcp/subnets", token=token)[1]
    sh("ip", "addr", "add", "10.77.0.1/24", "dev", "lan-a")
    sh("ip", "addr", "add", "10.77.1.1/24", "dev", "lan-b")
    restart_madmin()
    wait_for(lambda: lease("lan-a"), timeout=90, what="a lease on lan-a")
    # only the first of the list has DHCP
    assert lease("lan-b", attempts=2) is None


@only("auto", "list")
def test_client_gets_an_address_and_browses(token):
    dev = managed(token)["interface"]
    got = lease(dev)
    assert got and got["router"] == "10.77.0.1" and got["dns"].split() == ["8.8.8.8", "1.1.1.1"], got
    assert 100 <= int(got["ip"].rsplit(".", 1)[1]) <= 200, got
    assert browses(dev)
    here = resolves()
    assert here, "no DNS from the runner itself"
    assert resolves(dev) == here


@only("auto", "list")
def test_own_cards_get_no_address(token):
    """A request with the MAC of one of this machine's cards is not answered."""
    dev = managed(token)["interface"]
    mac = json.loads(sh("ip", "-j", "link", "show", wan()).stdout)[0]["address"]
    ns = ("ip", "-n", f"c-{dev}", "link", "set", "eth0", "address")
    before = json.loads(sh("ip", "-n", f"c-{dev}", "-j", "link", "show", "eth0").stdout)[0]["address"]
    sh(*ns, mac)
    try:
        assert lease(dev, attempts=3) is None
    finally:
        sh(*ns, before)
    assert lease(dev)


@only("auto", "list")
def test_second_card_on_the_bridge_of_the_lan(token):
    """Another card of this machine, with an address of the same network: the
    client still reaches the gateway through the right one."""
    dev = managed(token)["interface"]
    ns = f"c-{dev}"
    inside = ("ip", "-n", ns)
    sh(*inside, "addr", "flush", "dev", "eth0")
    sh("ip", "link", "add", "lan-x", "type", "veth", "peer", "name", "port-x", "netns", ns)
    try:
        sh(*inside, "link", "add", "br0", "type", "bridge")
        for port in ("eth0", "port-x"):
            sh(*inside, "link", "set", port, "master", "br0", "up")
        sh(*inside, "link", "set", "br0", "up")
        sh(*inside, "addr", "add", "10.77.0.240/24", "dev", "br0")
        sh(*inside, "route", "replace", "default", "via", "10.77.0.1")
        sh("ip", "addr", "add", "10.77.0.241/24", "dev", "lan-x")
        sh("ip", "link", "set", "lan-x", "up")
        time.sleep(2)
        right = json.loads(sh("ip", "-j", "link", "show", dev).stdout)[0]["address"]
        for _ in range(8):
            sh(*inside, "neigh", "flush", "dev", "br0")
            assert browses(dev)
            seen = json.loads(sh(*inside, "-j", "neigh", "show", "10.77.0.1").stdout)
            assert [n.get("lladdr") for n in seen] == [right], seen
        assert resolves(dev)
    finally:
        sh("ip", "link", "del", "lan-x", check=False)
        sh(*inside, "link", "del", "br0", check=False)
        sh(*inside, "addr", "flush", "dev", "eth0", check=False)


@only("auto", "list")
def test_managed_subnet_kept_and_tuned(token):
    """Not deleted nor moved; range and DNS can be changed and stay after a restart."""
    base = "/api/modules/dhcp/subnets"
    (subnet,) = request("GET", base, token=token)[1]
    one = f"{base}/{subnet['id']}"
    assert request("DELETE", one, token=token)[0] == 403
    assert request("PATCH", one, {"gateway": "10.77.0.9"}, token=token)[0] == 403
    assert request("PATCH", one, {"enabled": False}, token=token)[0] == 403

    status, out = request("PATCH", one, {"range_start": "10.77.0.50", "range_end": "10.77.0.60",
                                         "dns_servers": "9.9.9.9"}, token=token)
    assert status == 200, out
    restart_madmin()
    out = request("GET", one, token=token)[1]
    assert (out["range_start"], out["range_end"], out["dns_servers"]) == ("10.77.0.50", "10.77.0.60", "9.9.9.9"), out
    dev = managed(token)["interface"]
    got = wait_for(lambda: lease(dev), timeout=60, what="a lease after the restart")
    assert 50 <= int(got["ip"].rsplit(".", 1)[1]) <= 60 and got["dns"].split() == ["9.9.9.9"], got
    assert browses(dev)

    status, out = request("PATCH", "/api/provisioning/managed-lan", {"dns_servers": "1.0.0.1"}, token=token)
    assert status == 200, out
    assert request("GET", one, token=token)[1]["dns_servers"] == "1.0.0.1"
