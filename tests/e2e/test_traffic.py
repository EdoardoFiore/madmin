"""Real traffic through the firewall, on the engine in use
(MADMIN_E2E_ENGINE: iptables, nftables; the workflow runs this file on both).

Two network namespaces hang off the machine on veth pairs:

    lan 10.77.1.2 --- e2elan 10.77.1.1 [MADMIN] e2ewan 10.77.2.1 --- 10.77.2.2 wan

wan has no route back to 10.77.1.0/24: a reply from wan reaches lan only
when the machine NATs it. The servers answer with the client address they see.
"""
import os
import subprocess
import time

import pytest

from madmin_client import login, request, sh, wait_healthy

ENGINE = os.environ.get("MADMIN_E2E_ENGINE", "iptables").replace("-again", "")
LAN, WAN = "10.77.1.1", "10.77.2.1"
LAN_HOST, WAN_HOST = "10.77.1.2", "10.77.2.2"

SERVER = """
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
"""


def _ns_cleanup():
    for ns in ("lan", "wan"):
        sh("ip", "netns", "del", ns, check=False)
    for dev in ("e2elan", "e2ewan"):
        sh("ip", "link", "del", dev, check=False)


@pytest.fixture(scope="module")
def net():
    _ns_cleanup()
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")
    for ns, dev, host_ip, ns_ip in (("lan", "e2elan", LAN, LAN_HOST), ("wan", "e2ewan", WAN, WAN_HOST)):
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{host_ip}/24", "dev", dev)
        sh("ip", "link", "set", dev, "up")
        sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"{ns_ip}/24", "dev", "eth0")
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "eth0", "up")
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
    sh("ip", "netns", "exec", "lan", "ip", "route", "add", "default", "via", LAN)
    servers = [
        subprocess.Popen(["sudo", "-n", "python3", "-c", SERVER, LAN, "18080"]),
        subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "wan", "python3", "-c", SERVER, WAN_HOST, "18081"]),
        subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "python3", "-c", SERVER, LAN_HOST, "18083"]),
    ]
    time.sleep(1.5)
    yield
    for p in servers:
        p.terminate()
    sh("pkill", "-f", "BaseHTTPRequestHandler", check=False)
    _ns_cleanup()


@pytest.fixture(scope="module")
def token(net):
    wait_healthy()
    return login()


def fetch(ns, url):
    """The body (the address the server saw), or None when nothing answers."""
    res = sh("ip", "netns", "exec", ns, "curl", "-s", "--max-time", "3", url, check=False)
    return res.stdout.strip() if res.returncode == 0 else None


def add_rule(token, **rule):
    status, out = request("POST", "/api/firewall/rules", {"enabled": True, "comment": "e2e-traffic", **rule},
                          token=token)
    assert status in (200, 201), out
    status, applied = request("POST", "/api/firewall/apply", token=token)
    assert status == 200, applied
    return out


def delete_rule(token, rule):
    request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    request("POST", "/api/firewall/apply", token=token)


def test_engine_in_use(token):
    status, out = request("GET", "/api/firewall/engine", token=token)
    assert status == 200 and out["engine"] == ENGINE, out
    if ENGINE == "nftables":
        assert out["nftables"]["loaded"] and out["nftables"]["managed"], out
        assert not sh("iptables-save", check=False).stdout.count(":MADMIN_INPUT"), "iptables still has MADMIN"
    else:
        assert "MADMIN_INPUT" in sh("iptables-save", "-t", "filter").stdout
        assert sh("nft", "list", "table", "inet", "madmin", check=False).returncode != 0


def test_input_closed_then_opened(token):
    url = f"http://{LAN}:18080/"
    assert fetch("lan", url) is None, "the implicit INPUT drop let it through"
    rule = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="18080",
                    in_interface="e2elan")
    try:
        assert fetch("lan", url) == LAN_HOST
        # the counters see it (summed into the durable table)
        status, counters = request("GET", "/api/firewall/counters", token=token)
        assert status == 200, counters
        mine = [c for c in counters if c["rule_id"] == rule["id"]]
        assert mine and mine[0]["packets"] > 0, counters
    finally:
        delete_rule(token, rule)
    assert fetch("lan", url) is None, "closed again after the rule went"


def test_forward_denied_then_policy_nat(token):
    url = f"http://{WAN_HOST}:18081/"
    assert fetch("lan", url) is None, "the implicit FORWARD deny let it through"
    rule = add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="18081",
                    in_interface="e2elan", out_interface="e2ewan", policy_nat=True)
    try:
        # wan has no route to lan: the answer proves the masquerade
        assert fetch("lan", url) == WAN
    finally:
        delete_rule(token, rule)
    assert fetch("lan", url) is None


def test_port_forward(token):
    url = f"http://{WAN}:18082/"
    assert fetch("wan", url) is None
    rule = add_rule(token, table_name="nat", chain="PREROUTING", action="DNAT", protocol="tcp", port="18082",
                    in_interface="e2ewan", to_destination=f"{LAN_HOST}:18083")
    try:
        # DNAT and its FORWARD companion: lan sees the real client
        assert fetch("wan", url) == WAN_HOST
    finally:
        delete_rule(token, rule)
    assert fetch("wan", url) is None


def test_lan_isolation(token):
    """Gateway protection: from lan, the machine's address on another LAN
    interface is not reachable even with the port open on INPUT."""
    rule = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="18080")
    try:
        assert fetch("lan", f"http://{LAN}:18080/") == LAN_HOST
        # the server listens on LAN only; WAN:18080 would refuse, but the drop comes first
        res = sh("ip", "netns", "exec", "lan", "curl", "-s", "--max-time", "3", f"http://{WAN}:18080/", check=False)
        assert res.returncode == 28, f"expected a timeout (dropped), got curl exit {res.returncode}"
    finally:
        delete_rule(token, rule)
