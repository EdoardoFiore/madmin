"""The nftables engine (2.10.0): MADMIN switched to it, madmind loads the
ruleset, iptables is left to others, the table is repaired, kept across
restarts and loaded at boot. Run by the workflow after tests/e2e on
iptables, before test_traffic.py on nftables (MADMIN_E2E_ENGINE=nftables).
"""
import os
import subprocess

import pytest

from madmin_client import login, request, restart_madmin, set_engine, sh, wait_for

pytestmark = pytest.mark.skipif(os.environ.get("MADMIN_E2E_ENGINE") != "nftables",
                                reason="nftables engine step only")

MADMIND = "/opt/madmin/current/native/madmind"
STATE = "/var/lib/madmind/firewall.nft"


@pytest.fixture(scope="module")
def token():
    set_engine("nftables")
    return login()


def status(token):
    code, out = request("GET", "/api/firewall/engine", token=token)
    assert code == 200, out
    return out


def listing():
    return sh("nft", "-s", "list", "table", "inet", "madmin").stdout


def test_switched(token):
    out = status(token)
    assert out["engine"] == "nftables", out
    nft = out["nftables"]
    assert nft["loaded"] and nft["managed"] and nft["last_error"] is None, nft
    text = listing()
    for comment in ("MADMIN_BUILTIN_ESTABLISHED", "MADMIN_BUILTIN_LOOPBACK", "MADMIN_INPUT_IMPLICIT_DENY",
                    "MADMIN_IMPLICIT_DENY"):
        assert comment in text, comment
    assert "7443" in text


def test_iptables_released(token):
    saved = sh("iptables-save").stdout
    for prefix in (":MADMIN_", ":MOD_", ":MFWD_"):
        assert prefix not in saved, saved
    assert ":INPUT ACCEPT" in sh("iptables-save", "-t", "filter").stdout
    sets = sh("ipset", "list", "-name", check=False).stdout.split()
    assert not [s for s in sets if s.startswith("MADMIN_")], sets
    # what netfilter-persistent loads at boot has no MADMIN either
    assert "MADMIN_" not in sh("cat", "/etc/iptables/rules.v4").stdout


def test_boot_copy_is_the_compiled_ruleset(token):
    code, preview = request("GET", "/api/firewall/preview/nft", token=token)
    assert code == 200, preview
    assert sh("stat", "-c", "%a %U", STATE).stdout.split() == ["600", "root"]
    assert sh("cat", STATE).stdout == preview["script"]


def test_module_change_reaches_the_table(token):
    """A module's firewall call (IPsec tunnel) rebuilds the table without an apply."""
    ipsec = "/api/modules/strongswan/tunnels"
    before = listing()
    assert "udp dport 500" not in before
    code, tunnel = request("POST", ipsec, {"name": "e2enft", "remote_address": "203.0.113.19",
                                           "psk": "e2e-psk-0123456789abcdef"}, token=token)
    assert code == 200, tunnel
    try:
        wait_for(lambda: "udp dport 500" in listing(), timeout=75, what="IPsec ports in the table")
    finally:
        request("DELETE", f"{ipsec}/{tunnel['id']}", token=token)
    wait_for(lambda: "udp dport 500" not in listing(), timeout=75, what="IPsec ports gone")


def test_counters(token):
    sh("curl", "-sk", "-o", "/dev/null", "https://127.0.0.1:7443/api/health")
    out = sh("nft", "-j", "list", "table", "inet", "madmin").stdout
    assert '"counter"' in out
    code, counters = request("GET", "/api/firewall/counters", token=token)
    assert code == 200, counters


def test_repaired_when_changed_outside(token):
    repairs = status(token)["nftables"]["repairs"]
    sh("nft", "delete", "table", "inet", "madmin")
    wait_for(lambda: sh("nft", "list", "table", "inet", "madmin", check=False).returncode == 0,
             timeout=45, what="table loaded again")
    assert status(token)["nftables"]["repairs"] == repairs + 1
    # a rule added by hand goes too
    sh("nft", "add", "rule", "inet", "madmin", "input", "tcp", "dport", "9", "accept")
    wait_for(lambda: "dport 9 accept" not in listing(), timeout=45, what="foreign rule removed")


def test_restart_keeps_table(token):
    before = listing()
    restart_madmin()
    assert listing() == before
    assert status(login())["nftables"]["loaded"]


def test_boot(token):
    """madmind fw-boot in a network namespace of its own: the boot copy, or
    the fail-closed table when there is none or it does not load."""
    def boot(state):
        res = subprocess.run(["sudo", "-n", "unshare", "-n", "sh", "-c",
                              f"{MADMIND} fw-boot --state {state} && nft list table inet madmin"],
                             capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        return res.stdout
    loaded = boot(STATE)
    assert "MADMIN_BUILTIN_ESTABLISHED" in loaded and "MADMIN_FAIL_CLOSED" not in loaded
    closed = boot("/nonexistent/firewall.nft")
    assert "MADMIN_FAIL_CLOSED" in closed and closed.count("policy drop") == 2, closed
    sh("sh", "-c", "echo 'table inet madmin { chain x { garbage } }' > /tmp/broken.nft")
    assert "MADMIN_FAIL_CLOSED" in boot("/tmp/broken.nft")
