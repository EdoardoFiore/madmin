"""The system's own network through madmind (2.33.0): netplan files, the /32
addresses of the IP pools, MADMIN's restart from the panel."""
import pytest

from madmin_client import login, request, sh, wait_for, wait_healthy

FILE = "/etc/netplan/99-madmin-e2enet.yaml"


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def test_netplan_file(token):
    """Written and checked (`netplan generate`), never applied here: the
    interface does not exist, the runner's own network is not touched."""
    path = "/api/network/interfaces/e2enet/config"
    try:
        status, out = request("POST", path, {"interface": "e2enet", "dhcp4": False, "addresses": ["10.78.0.1/24"],
                                             "gateway": "10.78.0.254", "dns_servers": ["1.1.1.1"]}, token=token)
        assert status == 200, out
        text = sh("cat", FILE).stdout
        assert '- "10.78.0.1/24"' in text and 'via: "10.78.0.254"' in text, text
        assert sh("stat", "-c", "%a %U", FILE).stdout.strip() == "600 root"
        status, out = request("GET", path, token=token)
        assert status == 200 and out["config"]["addresses"] == ["10.78.0.1/24"], out
        assert out["config"]["gateway4"] == "10.78.0.254", out

        # a bad value never reaches netplan
        status, out = request("POST", path, {"interface": "e2enet", "dhcp4": False, "addresses": ["10.78.0.0/24"]},
                              token=token)
        assert status == 422, out
        assert sh("cat", FILE).stdout == text
    finally:
        status, out = request("DELETE", path, token=token)
    assert status == 200, out
    assert sh("test", "-e", FILE, check=False).returncode != 0
    assert request("DELETE", path, token=token)[0] == 404


def test_netplan_refused_keeps_the_previous_file(token):
    """A file of someone else that netplan cannot read: the new configuration
    is refused and not left behind."""
    other = "/etc/netplan/98-e2e-broken.yaml"
    try:
        sh("sh", "-c", f"printf 'network: [' > {other} && chmod 600 {other}")
        status, out = request("POST", "/api/network/interfaces/e2enet/config",
                              {"interface": "e2enet", "dhcp4": True}, token=token)
        assert status == 500 and "netplan" in out["detail"], out
        assert sh("test", "-e", FILE, check=False).returncode != 0
    finally:
        sh("rm", "-f", other, FILE)


def test_pool_addresses(token):
    """The addresses of an IP pool that answers ARP are on its interface while
    the pool exists; those of the interface are left alone."""
    def addresses():
        return sh("ip", "-4", "-o", "addr", "show", "dev", "e2epool").stdout
    sh("ip", "link", "del", "e2epool", check=False)
    sh("ip", "link", "add", "e2epool", "type", "dummy")
    pool = None
    try:
        sh("ip", "addr", "add", "10.79.0.1/24", "dev", "e2epool")
        sh("ip", "link", "set", "e2epool", "up")
        status, pool = request("POST", "/api/firewall/nat-pools", {"name": "e2epool", "value": "10.79.0.50-10.79.0.51"},
                               token=token)
        assert status in (200, 201), pool
        wait_for(lambda: "10.79.0.50/32" in addresses() and "10.79.0.51/32" in addresses(), timeout=20,
                 what="pool addresses on the interface")
    finally:
        if pool and pool.get("id"):
            status, out = request("DELETE", f"/api/firewall/nat-pools/{pool['id']}", token=token)
            assert status in (200, 204), out
        wait_for(lambda: "/32" not in addresses(), timeout=20, what="pool addresses removed")
        assert "10.79.0.1/24" in addresses()
        sh("ip", "link", "del", "e2epool", check=False)


def test_restart_from_the_panel(token):
    def pid(unit):
        return sh("systemctl", "show", "-p", "MainPID", "--value", unit).stdout.strip()
    before = pid("madmin"), pid("madmind")
    status, out = request("GET", "/api/services/madmin.service/status", token=token)
    assert status == 200 and out["active"] is True and out["enabled"] is True, out
    assert request("POST", "/api/services/ssh.service/restart", token=token)[0] == 403
    status, out = request("POST", "/api/services/madmin.service/restart", {}, token=token)
    assert status == 200 and out["success"], out
    wait_for(lambda: pid("madmin") not in ("0", before[0]) and pid("madmind") not in ("0", before[1]), timeout=90,
             what="madmin and madmind restarted")
    wait_healthy()
