"""The firewall engine (nftables only from 2.11.0): madmind loads the
ruleset, iptables is left to others, the table is repaired, kept across
restarts and loaded at boot. Runs after test_installed.py (modules active).
"""
import re
import subprocess

import pytest

from madmin_client import login, request, restart_madmin, sh, wait_for

MADMIND = "/opt/madmin/current/native/madmind"
STATE = "/var/lib/madmind/firewall.nft"


@pytest.fixture(scope="module")
def token():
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


def test_no_iptables_left(token):
    """Nothing of MADMIN in iptables, ipset or netfilter-persistent (the
    install no longer brings them; an upgrade releases them)."""
    saved = sh("iptables-save", check=False).stdout
    for prefix in (":MADMIN_", ":MOD_", ":MFWD_"):
        assert prefix not in saved, saved
    sets = sh("ipset", "list", "-name", check=False).stdout.split()
    assert not [s for s in sets if s.startswith("MADMIN_")], sets
    assert "MADMIN_" not in sh("cat", "/etc/iptables/rules.v4", check=False).stdout


def test_boot_copy_is_the_compiled_ruleset(token):
    code, preview = request("GET", "/api/firewall/preview/nft", token=token)
    assert code == 200, preview
    assert sh("stat", "-c", "%a %U", STATE).stdout.split() == ["600", "root"]
    # the boot copy leaves the fast path out (a device may not exist yet at boot)
    script = re.sub(r"\tflowtable fastpath \{\n.*?\n\t\}\n", "", preview["script"], flags=re.S)
    script = re.sub(r"\t\tmeta l4proto \{ tcp, udp \}[^\n]*MADMIN_FASTPATH\"\n", "", script)
    boot = sh("cat", STATE).stdout
    assert "flowtable" not in boot and boot == script


def test_module_change_reaches_the_table(token):
    """A module change (IPsec tunnel) reaches the table without an apply
    (the commit trigger, core.firewall.triggers)."""
    ipsec = "/api/modules/strongswan/tunnels"
    before = listing()
    assert "udp dport 500" not in before
    code, tunnel = request("POST", ipsec, {"name": "e2enft", "remote_address": "203.0.113.19",
                                           "psk": "e2e-psk-0123456789abcdef"}, token=token)
    assert code == 200, tunnel
    try:
        # well before the 60 s period: the commit asked for it
        wait_for(lambda: "udp dport 500" in listing(), timeout=20, what="IPsec ports in the table")
    finally:
        request("DELETE", f"{ipsec}/{tunnel['id']}", token=token)
    wait_for(lambda: "udp dport 500" not in listing(), timeout=20, what="IPsec ports gone")


def test_rules_deleted_while_counters_are_stored(token):
    """Storing the counters adds a row for each rule that has none: done while
    the rule is being deleted it made the deletion fail, and two deletions at
    once could wait for each other for ever (2.38.0)."""
    from concurrent.futures import ThreadPoolExecutor
    stop = []

    def poll():
        while not stop:
            assert request("GET", "/api/firewall/counters", token=token)[0] == 200

    def add(n):
        return request("POST", "/api/firewall/rules", {
            "table_name": "filter", "chain": "FORWARD", "action": "DROP", "protocol": "tcp", "port": str(20000 + n),
            "enabled": True, "comment": "e2e-delete"}, token=token)

    with ThreadPoolExecutor(8) as pool:
        polls = [pool.submit(poll) for _ in range(3)]
        try:
            for _ in range(4):
                rules = list(pool.map(add, range(4)))
                assert all(s in (200, 201) for s, _ in rules), rules
                gone = list(pool.map(lambda r: request("DELETE", f"/api/firewall/rules/{r[1]['id']}", token=token),
                                     rules))
                assert [s for s, _ in gone] == [204] * 4, gone
        finally:
            stop.append(True)
        for p in polls:
            p.result(timeout=60)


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
