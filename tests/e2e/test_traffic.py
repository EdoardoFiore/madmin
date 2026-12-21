"""Real traffic through the firewall (nftables, loaded by madmind).

Two network namespaces hang off the machine on veth pairs:

    lan 10.77.1.2 --- e2elan 10.77.1.1 [MADMIN] e2ewan 10.77.2.1 --- 10.77.2.2 wan

wan has no route back to 10.77.1.0/24: a reply from wan reaches lan only
when the machine NATs it. The servers answer with the client address they see.
"""
import json
import subprocess
import time

import pytest

from madmin_client import confirm_pending, login, request, restart_madmin, sh, wait_for, wait_healthy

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


def trace(token, src, dst, dport):
    status, out = request("POST", "/api/firewall/trace", {"protocol": "tcp", "source": src, "destination": dst,
                                                          "dport": dport}, token=token)
    assert status == 200, out
    return out


def test_engine_in_use(token):
    status, out = request("GET", "/api/firewall/engine", token=token)
    assert status == 200 and out["engine"] == "nftables", out
    assert out["nftables"]["loaded"] and out["nftables"]["managed"], out


def test_input_closed_then_opened(token):
    url = f"http://{LAN}:18080/"
    assert fetch("lan", url) is None, "the implicit INPUT drop let it through"
    tr = trace(token, LAN_HOST, LAN, 18080)
    assert tr["chain"] == "INPUT" and tr["in_interface"] == "e2elan", tr
    assert tr["decision"] == {"auto": "implicit_deny", "action": "DROP"}, tr
    rule = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="18080",
                    in_interface="e2elan")
    try:
        assert fetch("lan", url) == LAN_HOST
        tr = trace(token, LAN_HOST, LAN, 18080)
        assert tr["decision"]["rule_id"] == rule["id"] and tr["decision"]["action"] == "ACCEPT", tr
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
        # the tracer agrees: this rule, leaving with the address of e2ewan
        tr = trace(token, LAN_HOST, WAN_HOST, 18081)
        assert tr["chain"] == "FORWARD" and tr["out_interface"] == "e2ewan", tr
        assert tr["decision"]["rule_id"] == rule["id"], tr
        assert tr["snat"]["kind"] == "masquerade" and tr["snat"]["ip"] == WAN, tr
        assert tr["snat"]["rule_id"] == rule["id"], tr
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
        tr = trace(token, WAN_HOST, WAN, 18082)
        assert tr["dnat"]["rule_id"] == rule["id"] and tr["dnat"]["to"] == f"{LAN_HOST}:18083", tr
        assert tr["chain"] == "FORWARD" and tr["out_interface"] == "e2elan", tr
        assert tr["decision"] == {"auto": "dnat_companion", "action": "ACCEPT"}, tr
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


HOLD_SERVER = """
import socket, sys, threading, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(16)
held = []
while True:
    held.append(s.accept()[0])
"""

HOLD_CLIENT = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
print("up", flush=True)
time.sleep(int(sys.argv[3]))
"""


def _ours(sessions, port):
    return [s for s in sessions if s["orig"]["src"] == LAN_HOST and s["orig"].get("dport") == port]


V6_SERVER = """
import socket, sys
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen()
while True:
    c, _ = s.accept()
    c.sendall(b"ok")
    c.close()
"""

V6_CLIENT = """
import socket, sys
try:
    c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
    print(c.recv(16).decode())
except OSError:
    print("none")
"""


def test_ipv6_blocked(token):
    """IPv6 is not supported (2.39.0): nothing new reaches the machine or
    crosses it over IPv6, even where an IPv4 rule accepts the same port; the
    machine's own IPv6 (neighbor discovery, replies to what it opened) works."""
    host6, wan6, lan6, lanhost6 = "fd77:2::1", "fd77:2::2", "fd77:1::1", "fd77:1::2"
    forwarding = sh("sysctl", "-n", "net.ipv6.conf.all.forwarding").stdout.strip()
    sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
    for ns, dev, mine, theirs in (("wan", "e2ewan", host6, wan6), ("lan", "e2elan", lan6, lanhost6)):
        sh("ip", "-6", "addr", "add", f"{mine}/64", "dev", dev, "nodad")
        sh("ip", "netns", "exec", ns, "ip", "-6", "addr", "add", f"{theirs}/64", "dev", "eth0", "nodad")
    sh("ip", "netns", "exec", "lan", "ip", "-6", "route", "add", "default", "via", lan6)
    sh("ip", "netns", "exec", "wan", "ip", "-6", "route", "add", "fd77:1::/64", "via", host6)
    servers = [
        subprocess.Popen(["sudo", "-n", "python3", "-c", V6_SERVER, host6, "18090"]),
        subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "wan", "python3", "-c", V6_SERVER, wan6, "18091"]),
    ]
    rules = []
    try:
        time.sleep(1.5)
        rules = [
            add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="18090",
                     in_interface="e2ewan"),
            add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="18091",
                     in_interface="e2elan", out_interface="e2ewan"),
        ]
        ruleset = sh("nft", "list", "table", "inet", "madmin").stdout
        assert 'meta nfproto ipv6 jump ipv6_input comment "MADMIN_IPV6"' in ruleset, ruleset
        assert 'meta nfproto ipv6 drop comment "MADMIN_IPV6"' in ruleset, ruleset

        def connect(ns, addr, port):
            cmd = ["python3", "-c", V6_CLIENT, addr, str(port)]
            return sh(*(["ip", "netns", "exec", ns] if ns else []), *cmd, check=False).stdout.strip()

        assert connect("wan", host6, 18090) == "none", "IPv6 reached the machine"
        assert sh("ip", "netns", "exec", "wan", "ping", "-6", "-c", "1", "-W", "2", host6,
                  check=False).returncode != 0, "echo request over IPv6 answered"
        assert connect("lan", wan6, 18091) == "none", "IPv6 crossed the machine"
        # the machine's own IPv6: neighbor discovery and replies to what it opened
        assert connect(None, wan6, 18091) == "ok"
        assert sh("ping", "-6", "-c", "1", "-W", "2", wan6, check=False).returncode == 0
    finally:
        for rule in rules:
            delete_rule(token, rule)
        for p in servers:
            p.terminate()
        sh("pkill", "-f", "socket.AF_INET6", check=False)
        for ns, dev, mine, theirs in (("wan", "e2ewan", host6, wan6), ("lan", "e2elan", lan6, lanhost6)):
            sh("ip", "-6", "addr", "del", f"{mine}/64", "dev", dev, check=False)
        sh("sysctl", "-qw", f"net.ipv6.conf.all.forwarding={forwarding}")


def test_sessions_judged_and_closed(token):
    """madmind reads conntrack, judges each connection against the loaded
    ruleset, and closes the ones no longer allowed (ctnetlink)."""
    port = 18084
    procs = [subprocess.Popen(["sudo", "-n", "python3", "-c", HOLD_SERVER, LAN, str(port)])]
    rule = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port=str(port),
                    in_interface="e2elan")
    try:
        time.sleep(1)
        for _ in range(2):
            p = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "python3", "-c", HOLD_CLIENT, LAN,
                                  str(port), "120"], stdout=subprocess.PIPE, text=True)
            procs.append(p)
            assert p.stdout.readline().strip() == "up"

        status, out = request("GET", "/api/firewall/sessions", token=token)
        assert status == 200, out
        mine = _ours(out["sessions"], port)
        assert len(mine) == 2, out
        for s in mine:
            assert s["proto"] == 6 and s["tcp_state"] == "established", s
            v = s["verdict"]
            assert (v["decision"], v["hook"], v["rule"]) == ("allowed", "input", f"ID_{rule['id']}"), s

        # One closed by hand
        first = mine[0]
        key = {"id": first["id"], "proto": first["proto"], "orig": first["orig"], "zone": first["zone"]}
        status, out = request("POST", "/api/firewall/sessions/close", {"sessions": [key]}, token=token)
        assert status == 200 and out["closed"] == 1, out

        # The rule goes: the other is still open, now judged not allowed
        delete_rule(token, rule)
        rule = None
        status, out = request("GET", "/api/firewall/sessions", token=token)
        mine = _ours(out["sessions"], port)
        assert len(mine) == 1 and mine[0]["verdict"]["decision"] == "denied", out
        assert mine[0]["verdict"]["rule"] == "MADMIN_INPUT_IMPLICIT_DENY", mine

        status, preview = request("POST", "/api/firewall/sessions/revoked", {"dry_run": True}, token=token)
        assert status == 200 and preview["close"] >= 1 and preview["deleted"] == 0, preview
        assert any(x["src"] == LAN_HOST and x["dport"] == port for x in preview["samples"]), preview
        status, done = request("POST", "/api/firewall/sessions/revoked", {"dry_run": False}, token=token)
        assert status == 200 and done["deleted"] >= 1, done
        status, out = request("GET", "/api/firewall/sessions", token=token)
        assert not _ours(out["sessions"], port), out
    finally:
        if rule:
            delete_rule(token, rule)
        for p in procs:
            p.terminate()
        sh("pkill", "-f", "held.append|socket.create_connection", check=False)


def test_flush_conntrack_of_a_drop(token):
    """A DROP added above an ACCEPT: the rule's own sessions, previewed and closed."""
    port = 18085
    procs = [subprocess.Popen(["sudo", "-n", "python3", "-c", HOLD_SERVER, LAN, str(port)])]
    accept = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port=str(port),
                      in_interface="e2elan")
    drop = None
    try:
        time.sleep(1)
        p = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "python3", "-c", HOLD_CLIENT, LAN,
                              str(port), "120"], stdout=subprocess.PIPE, text=True)
        procs.append(p)
        assert p.stdout.readline().strip() == "up"
        drop = add_rule(token, table_name="filter", chain="INPUT", action="DROP", protocol="tcp", port=str(port),
                        in_interface="e2elan")
        # the DROP goes last: the ACCEPT above still decides, nothing to close
        status, out = request("POST", f"/api/firewall/rules/{drop['id']}/flush-conntrack", {"dry_run": True},
                              token=token)
        assert status == 200 and out["close"] == 0, out
        # moved above the ACCEPT: now it decides
        status, reordered = request("PUT", "/api/firewall/rules/order",
                                    [{"id": drop["id"], "order": 0}, {"id": accept["id"], "order": 1}], token=token)
        assert status == 200, reordered
        request("POST", "/api/firewall/apply", token=token)
        status, out = request("POST", f"/api/firewall/rules/{drop['id']}/flush-conntrack", {"dry_run": True},
                              token=token)
        assert status == 200 and out["close"] == 1 and out["deleted"] == 0, out
        status, out = request("POST", f"/api/firewall/rules/{drop['id']}/flush-conntrack", {"dry_run": False},
                              token=token)
        assert status == 200 and out["deleted"] == 1, out
    finally:
        for r in (drop, accept):
            if r:
                delete_rule(token, r)
        for p in procs:
            p.terminate()
        sh("pkill", "-f", "held.append|socket.create_connection", check=False)


LAN_HOST2 = "10.77.1.3"   # a second client of lan (extra address of its eth0)
ENV = "/opt/madmin/etc/madmin.env"

HOLD_CLIENT_FROM = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3, source_address=(sys.argv[4], 0))
print("up", flush=True)
time.sleep(int(sys.argv[3]))
"""


def _object(token, name, value):
    status, obj = request("POST", "/api/firewall/addresses", {"name": name, "type": "cidr", "value": f"{value}/32"},
                          token=token)
    assert status in (200, 201), obj
    return obj


def test_forward_drop_below_accept_spares_the_allowed_client(token):
    """Two clients of lan browse wan. An ACCEPT for one, then a DROP for the
    whole range placed below it: closing the DROP's sessions closes the other
    client's only, as the chain order decides."""
    port = 18086
    sh("ip", "netns", "exec", "lan", "ip", "addr", "add", f"{LAN_HOST2}/24", "dev", "eth0", check=False)
    procs = [subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "wan", "python3", "-c", HOLD_SERVER, WAN_HOST,
                               str(port)])]
    one = _object(token, "e2e-client-1", LAN_HOST)
    status, lan_net = request("POST", "/api/firewall/addresses",
                              {"name": "e2e-lan-net", "type": "cidr", "value": "10.77.1.0/24"}, token=token)
    assert status in (200, 201), lan_net
    common = {"table_name": "filter", "chain": "FORWARD", "protocol": "tcp", "port": str(port),
              "in_interface": "e2elan", "out_interface": "e2ewan"}
    # Everyone allowed first (policy NAT: wan has no route back), then the narrowing
    allow_all = add_rule(token, action="ACCEPT", policy_nat=True, source_refs=[{"object_id": lan_net["id"]}],
                         **common)
    rules = [allow_all]
    try:
        time.sleep(1)
        for src in (LAN_HOST, LAN_HOST2):
            p = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "python3", "-c", HOLD_CLIENT_FROM,
                                  WAN_HOST, str(port), "120", src], stdout=subprocess.PIPE, text=True)
            procs.append(p)
            assert p.stdout.readline().strip() == "up"
        delete_rule(token, allow_all)
        rules = []
        # client 1 allowed, then the range dropped below it
        allow_one = add_rule(token, action="ACCEPT", policy_nat=True, source_refs=[{"object_id": one["id"]}],
                             **common)
        rules.append(allow_one)
        drop = add_rule(token, action="DROP", source_refs=[{"object_id": lan_net["id"]}], **common)
        rules.append(drop)
        status, order = request("GET", "/api/firewall/rules?chain=FORWARD", token=token)
        ids = [r["id"] for r in order]
        assert ids.index(allow_one["id"]) < ids.index(drop["id"]), ids

        status, out = request("GET", "/api/firewall/sessions", token=token)
        verdicts = {s["orig"]["src"]: s["verdict"] for s in out["sessions"]
                    if s["orig"].get("dport") == port and s["orig"]["dst"] == WAN_HOST}
        assert verdicts[LAN_HOST]["decision"] == "allowed", verdicts
        assert verdicts[LAN_HOST]["rule"] == f"ID_{allow_one['id']}", verdicts
        assert verdicts[LAN_HOST2]["decision"] == "denied", verdicts
        assert verdicts[LAN_HOST2]["rule"] == f"ID_{drop['id']}", verdicts

        status, preview = request("POST", f"/api/firewall/rules/{drop['id']}/flush-conntrack", {"dry_run": True},
                                  token=token)
        assert status == 200 and preview["close"] == 1, preview
        assert [x["src"] for x in preview["samples"]] == [LAN_HOST2], preview
        status, done = request("POST", f"/api/firewall/rules/{drop['id']}/flush-conntrack", {"dry_run": False},
                               token=token)
        assert status == 200 and done["deleted"] == 1, done
        status, out = request("GET", "/api/firewall/sessions", token=token)
        left = sorted(s["orig"]["src"] for s in out["sessions"]
                      if s["orig"].get("dport") == port and s["orig"]["dst"] == WAN_HOST)
        assert left == [LAN_HOST], left
    finally:
        for r in rules:
            delete_rule(token, r)
        for o in (one, lan_net):
            request("DELETE", f"/api/firewall/addresses/{o['id']}", token=token)
        for p in procs:
            p.terminate()
        sh("pkill", "-f", "held.append|socket.create_connection", check=False)
        sh("ip", "netns", "exec", "lan", "ip", "addr", "del", f"{LAN_HOST2}/24", "dev", "eth0", check=False)


def _iperf(seconds=5):
    res = sh("ip", "netns", "exec", "lan", "iperf3", "-c", WAN_HOST, "-t", str(seconds), "-J", check=False)
    assert res.returncode == 0, res.stdout[-2000:] + res.stderr
    import json
    return json.loads(res.stdout)["end"]["sum_received"]["bits_per_second"]


def _set_flowtable(on):
    sh("sed", "-i", "/^FIREWALL_FLOWTABLE=/d", ENV)
    if not on:
        sh("sh", "-c", f"echo FIREWALL_FLOWTABLE=false >> {ENV}")
    restart_madmin()
    tok = login()
    # the restart loads the boot copy (no fast path); the backend applies the full one
    request("POST", "/api/firewall/apply", token=tok)
    return tok


def test_fast_path_offloads_and_benchmark(token):
    """Forwarded connections move to the flowtable once established and
    still go through policy NAT; the throughput with and without it is
    printed (iperf3, lan -> wan through the machine)."""
    srv = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "wan", "iperf3", "-s", "-B", WAN_HOST])
    rule = add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="5201",
                    in_interface="e2elan", out_interface="e2ewan", policy_nat=True)
    try:
        time.sleep(1)
        status, ruleset = request("GET", "/api/firewall/preview/nft", token=token)
        assert status == 200, ruleset
        script = ruleset.get("script", "") if isinstance(ruleset, dict) else str(ruleset)
        assert "flowtable fastpath" in script and '"e2elan"' in script and '"e2ewan"' in script, script[:2000]

        long = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "iperf3", "-c", WAN_HOST, "-t", "6"],
                                stdout=subprocess.DEVNULL)

        def offloaded():
            _, out = request("GET", "/api/firewall/sessions", token=token)
            return [s for s in out.get("sessions", [])
                    if s["orig"].get("dport") == 5201 and s.get("offloaded")]
        flows = wait_for(offloaded, timeout=5, interval=0.5, what="an offloaded iperf3 flow")
        assert flows[0]["reply"]["dst"] == WAN, flows  # still masqueraded
        long.wait(timeout=20)

        with_fast = _iperf()
        token2 = _set_flowtable(False)
        try:
            status, ruleset = request("GET", "/api/firewall/preview/nft", token=token2)
            script = ruleset.get("script", "") if isinstance(ruleset, dict) else str(ruleset)
            assert "flowtable" not in script, script[:2000]
            without = _iperf()
        finally:
            _set_flowtable(True)
        line = (f"throughput lan->wan (iperf3, policy NAT): fast path {with_fast / 1e9:.2f} Gbit/s, "
                f"chains only {without / 1e9:.2f} Gbit/s ({with_fast / max(without, 1):.2f}x)\n")
        with open("/tmp/madmin-throughput.txt", "w") as f:
            f.write(line)
        # CI machines are noisy: only a clear loss fails
        assert with_fast > 0.7 * without, (with_fast, without)
    finally:
        delete_rule(token, rule)
        srv.terminate()
        sh("pkill", "-f", "iperf3", check=False)


def _blocked(token, **filters):
    q = "&".join(f"{k}={v}" for k, v in filters.items())
    status, out = request("GET", f"/api/logs/blocked?per_page=200&{q}", token=token)
    assert status == 200, out
    return out["items"]


def test_blocked_packets_logged(token):
    """2.29.0: a DROP with logging gets an NFLOG copy before it; madmind
    reads the group, the backend stores the packet in the day's partition."""
    status, out = request("POST", "/api/firewall/rules", {"table_name": "filter", "chain": "INPUT", "action": "ACCEPT",
                                                          "protocol": "tcp", "port": "18090", "log_blocked": True},
                          token=token)
    assert status == 400, "logging on an ACCEPT refused"
    rule = add_rule(token, table_name="filter", chain="INPUT", action="DROP", protocol="tcp", port="18090",
                    in_interface="e2elan", log_blocked=True)
    try:
        assert rule["log_blocked"] is True
        ruleset = sh("nft", "list", "table", "inet", "madmin").stdout
        assert f'log prefix "MB ID_{rule["id"]} " group 1' in ruleset, ruleset
        assert fetch("lan", f"http://{LAN}:18090/") is None
        # the tracer passes over the log rule and stops at the drop
        tr = trace(token, LAN_HOST, LAN, 18090)
        assert tr["decision"]["rule_id"] == rule["id"] and tr["decision"]["action"] == "DROP", tr
        found = wait_for(lambda: _blocked(token, rule=f"ID_{rule['id']}", src=LAN_HOST), timeout=30,
                         what="blocked packet stored")
        p = found[0]
        assert (p["chain"], p["action"], p["proto"], p["dst"], p["dport"], p["iif"]) == \
            ("INPUT", "DROP", 6, LAN, 18090, "e2elan"), p
        assert "S" in (p["tcp_flags"] or "") and p["rule_label"] == "e2e-traffic" and p["length"] > 0, p
        status, stats = request("GET", f"/api/logs/blocked/stats?src={LAN_HOST}", token=token)
        assert status == 200 and stats["total"] >= 1 and stats["sources"][0]["key"] == LAN_HOST, stats
        status, csv = request("GET", f"/api/logs/blocked/export?rule=ID_{rule['id']}", token=token)
        assert status == 200 and LAN_HOST in csv, csv
        # the day's partition holds it
        parts = sh("runuser", "-u", "postgres", "--", "psql", "-tAd", "madmin", "-c",
                   "SELECT relname FROM pg_class WHERE relname LIKE 'fw_blocked_log_2%'").stdout
        assert "fw_blocked_log_" in parts, parts
    finally:
        delete_rule(token, rule)
    assert f'MB ID_{rule["id"]}' not in sh("nft", "list", "table", "inet", "madmin").stdout


def test_implicit_forward_drop_logged(token):
    status, s = request("GET", "/api/logs/blocked/settings", token=token)
    assert status == 200 and s["log_forward_deny"] is False and s["error"] is None, s
    status, s = request("PATCH", "/api/logs/blocked/settings", {"log_forward_deny": True, "rate": 50}, token=token)
    assert status == 200 and s["log_forward_deny"] and s["rate"] == 50, s
    try:
        assert 'log prefix "MB forward " group 1' in sh("nft", "list", "table", "inet", "madmin").stdout
        assert fetch("lan", f"http://{WAN_HOST}:18081/") is None
        found = wait_for(lambda: [p for p in _blocked(token, rule="forward", src=LAN_HOST) if p["dport"] == 18081],
                         timeout=30, what="implicit forward drop stored")
        assert (found[0]["chain"], found[0]["iif"], found[0]["oif"]) == ("FORWARD", "e2elan", "e2ewan"), found[0]
    finally:
        status, s = request("PATCH", "/api/logs/blocked/settings", {"log_forward_deny": False, "rate": 10},
                            token=token)
        assert status == 200, s
    assert "MB forward" not in sh("nft", "list", "table", "inet", "madmin").stdout
    status, _ = request("PATCH", "/api/logs/blocked/settings", {"retention_days": 0}, token=token)
    assert status == 422
    assert request("GET", "/api/logs/blocked")[0] == 401


def _traffic(token, **filters):
    q = "&".join(f"{k}={v}" for k, v in filters.items())
    status, out = request("GET", f"/api/logs/traffic?per_page=200&{q}", token=token)
    assert status == 200, out
    return out["items"]


def test_traffic_logged_when_the_connection_ends(token):
    """2.30.0: a policy with traffic logging marks its connections; madmind
    hears the conntrack DESTROY and the backend stores one row with the NAT
    and the bytes both ways."""
    status, out = request("POST", "/api/firewall/rules", {"table_name": "filter", "chain": "INPUT", "action": "DROP",
                                                          "protocol": "tcp", "port": "18091", "log_traffic": True},
                          token=token)
    assert status == 400, "traffic logging on a DROP refused"
    # TIME_WAIT would keep a closed connection 120 s: shortened for the test
    before = sh("sysctl", "-n", "net.netfilter.nf_conntrack_tcp_timeout_time_wait").stdout.strip()
    sh("sysctl", "-qw", "net.netfilter.nf_conntrack_tcp_timeout_time_wait=1")
    rule = add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="18081",
                    in_interface="e2elan", out_interface="e2ewan", policy_nat=True, log_traffic=True)
    try:
        assert rule["log_traffic"] is True
        assert "ct mark set" in sh("nft", "list", "table", "inet", "madmin").stdout
        assert fetch("lan", f"http://{WAN_HOST}:18081/") == WAN, "the policy NAT still applies"
        # a fast path connection stays up to 40 s after its end, then waits for
        # the kernel's next collection of expired entries (up to a minute)
        found = wait_for(lambda: [r for r in _traffic(token, rule_id=rule["id"]) if r["dport"] == 18081],
                         timeout=180, what="connection logged after it ended")
        r = found[0]
        assert (r["src"], r["dst"], r["proto"], r["snat"]) == (LAN_HOST, WAN_HOST, 6, WAN), r
        assert r["rule_label"] == "e2e-traffic" and r["replied"], r
        assert r["bytes_out"] > 0 and r["bytes_in"] > 0 and r["start"] and r["duration_ms"] is not None, r
        status, stats = request("GET", f"/api/logs/traffic/stats?src={LAN_HOST}", token=token)
        assert status == 200 and stats["sessions"] >= 1 and stats["bytes"] > 0, stats
        status, csv = request("GET", f"/api/logs/traffic/export?rule_id={rule['id']}", token=token)
        assert status == 200 and LAN_HOST in csv, csv
        status, s = request("GET", "/api/logs/traffic/settings", token=token)
        assert status == 200 and s["accounting"] and s["timestamps"] and s["error"] is None, s
    finally:
        delete_rule(token, rule)
        sh("sysctl", "-qw", f"net.netfilter.nf_conntrack_tcp_timeout_time_wait={before or 120}")
    # a connection of no logging rule is not recorded
    n = len(_traffic(token, src=LAN_HOST))
    other = add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="18081",
                     in_interface="e2elan", out_interface="e2ewan", policy_nat=True)
    try:
        assert fetch("lan", f"http://{WAN_HOST}:18081/") == WAN
        time.sleep(8)
        assert len(_traffic(token, src=LAN_HOST)) == n
    finally:
        delete_rule(token, other)
    status, _ = request("PATCH", "/api/logs/traffic/settings", {"retention_days": 0}, token=token)
    assert status == 422
    assert request("GET", "/api/logs/traffic")[0] == 401



def test_traffic_log_turns_itself_off(token):
    """2.30.0: a traffic log with an end (log_traffic_hours) is turned off
    by the backend once its time is up, and the firewall loses the mark."""
    def marks():
        # policy NAT marks of other rules may be there too: count, not presence
        return sh("nft", "list", "table", "inet", "madmin").stdout.count("ct mark set")

    base = marks()
    rule = add_rule(token, table_name="filter", chain="FORWARD", action="ACCEPT", protocol="tcp", port="18082",
                    in_interface="e2elan", out_interface="e2ewan", log_traffic=True, log_traffic_hours=4)
    try:
        assert rule["log_traffic"] is True and rule["log_traffic_until"], rule
        # keeping the end: an edit without log_traffic_hours leaves it
        status, kept = request("PATCH", f"/api/firewall/rules/{rule['id']}", {"comment": "e2e-traffic-end"},
                               token=token)
        assert status == 200 and kept["log_traffic_until"] == rule["log_traffic_until"], kept
        assert marks() > base
        # its time is up: within a minute the log is off and the mark gone
        sh("runuser", "-u", "postgres", "--", "psql", "-qd", "madmin", "-c",
           "UPDATE machine_firewall_rule SET log_traffic_until = now() - interval '1 minute' "
           f"WHERE id = '{rule['id']}'")

        def off():
            status, rules = request("GET", "/api/firewall/rules", token=token)
            mine = [r for r in rules if r["id"] == rule["id"]]
            return mine and not mine[0]["log_traffic"] and mine[0]["log_traffic_until"] is None

        wait_for(off, timeout=150, what="traffic log turned off at its end")
        wait_for(lambda: marks() == base, timeout=30, what="traffic mark removed from the ruleset")
    finally:
        delete_rule(token, rule)
    status, _ = request("POST", "/api/firewall/rules", {"table_name": "filter", "chain": "FORWARD",
                                                        "action": "ACCEPT", "log_traffic": True,
                                                        "log_traffic_hours": 25}, token=token)
    assert status == 422, "at most 24 hours"


def test_firewall_activity_history(token):
    """2.30.0: the dashboard chart reads the firewall activity rows."""
    status, rows = request("GET", "/api/system/firewall/history?hours=1", token=token)
    assert status == 200 and isinstance(rows, list), rows
    for r in rows:
        assert set(r) == {"timestamp", "sessions", "sessions_max", "logged", "blocked"}, r
    assert request("GET", "/api/system/firewall/history?hours=48", token=token)[0] == 422


# One kept-alive connection to the panel from the lan namespace: each line
# read is a request ("METHOD path body"), each answer a line (status + body).
PANEL_CLIENT = """
import http.client, json, ssl, sys
c = http.client.HTTPSConnection(sys.argv[1], 7443, context=ssl._create_unverified_context(), timeout=15)
c.connect()
c.auto_open = 0   # never a second connection
print("up", flush=True)
for line in sys.stdin:
    method, path, body = line.rstrip("\\n").split(" ", 2)
    c.request(method, path, body=body or None,
              headers={"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"})
    r = c.getresponse()
    print(json.dumps([r.status, json.loads(r.read() or b"null")]), flush=True)
"""


def test_confirm_refused_to_a_client_that_would_be_locked_out(token):
    """2.30.1: the rule opening the panel is turned off; the browser's open
    connection still passes (ESTABLISHED), but its confirmation is refused:
    from there the panel could not be opened again."""
    panel = f"https://{LAN}:7443/api/health"
    comment = "e2e-panel-lan"

    def rule_id():
        # looked up every time: a rollback writes the rules back with new ids
        status, rules = request("GET", "/api/firewall/rules?chain=INPUT", token=token)
        assert status == 200, rules
        return next((r["id"] for r in rules if r["comment"] == comment), None)

    def opens():
        return sh("ip", "netns", "exec", "lan", "curl", "-sk", "--max-time", "3", panel, check=False).returncode == 0

    def close_panel():
        status, out = request("PATCH", f"/api/firewall/rules/{rule_id()}", {"enabled": False}, token=token)
        assert status == 200, out

    # the default rule opens the panel on the WAN only
    add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="7443",
             in_interface="e2elan", comment=comment)
    confirm_pending()
    assert opens(), "the panel answers the lan client before the change"
    client = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "lan", "python3", "-c", PANEL_CLIENT, LAN, token],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(method, path, body=""):
        client.stdin.write(f"{method} {path} {body}\n")
        client.stdin.flush()
        line = client.stdout.readline()
        assert line, "the client lost its connection"
        return json.loads(line)

    try:
        assert client.stdout.readline().strip() == "up"
        assert ask("GET", "/api/firewall/commit")[0] == 200

        # a change that leaves the panel open is confirmed as before
        other = add_rule(token, table_name="filter", chain="INPUT", action="ACCEPT", protocol="tcp", port="18085")
        status, out = ask("POST", "/api/firewall/commit/confirm", "{}")
        assert status == 200 and out["outcome"] == "confirmed", out
        delete_rule(token, other)
        confirm_pending()

        close_panel()
        assert not opens(), "a new connection is dropped"
        status, out = ask("POST", "/api/firewall/commit/confirm", "{}")
        assert status == 409 and LAN_HOST in out["detail"], out
        status, state = ask("GET", "/api/firewall/commit")
        assert status == 200 and state["pending"], "still on trial: " + str(state)
        status, out = request("POST", "/api/firewall/commit/rollback", token=token)
        assert status == 200 and out["outcome"] == "rolled_back", out
        assert opens(), "back after the rollback"

        # asked for explicitly, it is confirmed
        close_panel()
        status, out = ask("POST", "/api/firewall/commit/confirm", '{"force": true}')
        assert status == 200 and out["outcome"] == "confirmed", out
        assert not opens()
    finally:
        client.stdin.close()   # its loop ends
        client.wait(timeout=20)
        left = rule_id()
        if left:
            delete_rule(token, {"id": left})
        confirm_pending()


# -- NAT of the VPN towards the LANs (2.32.0) -------------------------------

def _put_key(name, value):
    subprocess.run(["sudo", "-n", "tee", f"/etc/wireguard/{name}"], input=value + "\n", text=True,
                   capture_output=True, check=True)
    sh("chmod", "600", f"/etc/wireguard/{name}")


def test_vpn_nat_towards_the_lan(token):
    """A WireGuard client in wan reaches a server in lan: with its own address
    by default, with MADMIN's when the instance has NAT towards the LANs. An
    instance from before 2.32.0 keeps the NAT it had."""
    base = "/api/modules/wireguard/instances"
    status, inst = request("POST", base, {"name": "e2enat", "port": 51993, "subnet": "10.194.0.0/24",
                                          "tunnel_mode": "split",
                                          "routes": [{"network": "10.77.1.0/24", "interface": "e2elan"}]},
                           token=token)
    assert status == 201 and inst["nat_lan"] is False, inst
    path = f"{base}/{inst['id']}"
    url = f"http://{LAN_HOST}:18083/"

    def seen():
        return fetch("wan", url)
    try:
        status, out = request("PATCH", path, {"endpoint": WAN}, token=token)
        assert status == 200, out
        status, out = request("POST", f"{path}/start", token=token)
        assert status == 200 and out["status"] == "running", out
        status, client = request("POST", f"{path}/clients", {"name": "nat1"}, token=token)
        assert status == 201, client
        status, text = request("GET", f"{path}/clients/nat1/config", token=token)
        assert status == 200, text
        prof = {k.strip(): v.strip() for k, _, v in (line.partition("=") for line in text.splitlines()) if v}
        _put_key("e2enat.key", prof["PrivateKey"])
        _put_key("e2enat.psk", prof["PresharedKey"])
        for cmd in (["ip", "link", "add", "wgnat", "type", "wireguard"],
                    ["wg", "set", "wgnat", "private-key", "/etc/wireguard/e2enat.key", "peer", prof["PublicKey"],
                     "preshared-key", "/etc/wireguard/e2enat.psk", "endpoint", prof["Endpoint"],
                     "allowed-ips", "10.194.0.0/24,10.77.1.0/24", "persistent-keepalive", "1"],
                    ["ip", "addr", "add", prof["Address"], "dev", "wgnat"],
                    ["ip", "link", "set", "wgnat", "up"],
                    ["ip", "route", "add", "10.77.1.0/24", "dev", "wgnat"]):
            sh("ip", "netns", "exec", "wan", *cmd)
        address = prof["Address"].split("/")[0]

        wait_for(lambda: seen() == address, timeout=40, what="lan sees the VPN client's address")

        status, out = request("PATCH", path, {"nat_lan": True}, token=token)
        assert status == 200, out
        wait_for(lambda: seen() == LAN, timeout=20, what="lan sees MADMIN's address")
        status, out = request("PATCH", path, {"nat_lan": False}, token=token)
        assert status == 200, out
        wait_for(lambda: seen() == address, timeout=20, what="NAT towards the LAN off again")

        # upgrade from a release without the column: the step adds it, the
        # instance (split, with a LAN route) keeps the NAT it had
        for query in ("ALTER TABLE wg_instance DROP COLUMN nat_lan",
                      "DELETE FROM schema_version WHERE component = 'wireguard'"):
            sh("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-d", "madmin", "-c", query)
        restart_madmin()
        wait_healthy()
        status, out = request("GET", path, token=token)
        assert status == 200 and out["nat_lan"] is True, out
        wait_for(lambda: seen() == LAN, timeout=40, what="the NAT of the old instance kept")
    finally:
        sh("ip", "netns", "exec", "wan", "ip", "link", "del", "wgnat", check=False)
        sh("rm", "-f", "/etc/wireguard/e2enat.key", "/etc/wireguard/e2enat.psk", check=False)
        request("DELETE", path, token=token)


def test_openvpn_nat_towards_the_lan(token):
    """An OpenVPN client in wan reaches a server in lan through a split
    tunnel: with its own address by default, with MADMIN's when the instance
    has NAT towards the LANs (the same rule as WireGuard's, 2.32.0)."""
    base = "/api/modules/openvpn/instances"
    conf, pid, log = "/etc/openvpn/e2e-natpeer.ovpn", "/run/e2e-ovpn-nat.pid", "/var/log/openvpn/e2e-natpeer.log"
    status, inst = request("POST", base, {"name": "e2eovnat", "port": 51196, "subnet": "10.198.0.0/24",
                                          "tunnel_mode": "split", "endpoint": WAN,
                                          "routes": [{"network": "10.77.1.0/24", "interface": "e2elan"}]},
                           token=token, timeout=600)
    assert status == 201 and inst["nat_lan"] is False, inst
    path = f"{base}/{inst['id']}"
    url = f"http://{LAN_HOST}:18083/"

    def seen():
        return fetch("wan", url)
    try:
        status, out = request("POST", f"{path}/start", token=token, timeout=180)
        assert status == 200 and out["status"] == "running", out
        status, client = request("POST", f"{path}/clients", {"name": "nat1"}, token=token, timeout=300)
        assert status == 201, client
        address = client["allocated_ip"].split("/")[0]
        status, profile = request("GET", f"{path}/clients/nat1/config", token=token)
        assert status == 200 and f"remote {WAN}" in profile, profile
        assert 'route 10.77.1.0 255.255.255.0' in sh("cat", f"/etc/openvpn/server/{inst['id']}.conf").stdout
        subprocess.run(["sudo", "-n", "tee", conf], input=profile, text=True, capture_output=True, check=True)
        sh("chmod", "600", conf)
        sh("ip", "netns", "exec", "wan", "openvpn", "--config", conf, "--daemon", "e2e-natpeer",
           "--writepid", pid, "--log", log)
        try:
            wait_for(lambda: seen() == address, timeout=60, what="lan sees the OpenVPN client's address")
        except AssertionError:
            print(sh("cat", log, check=False).stdout)
            print(sh("ip", "netns", "exec", "wan", "ip", "route", check=False).stdout)
            raise

        status, out = request("PATCH", path, {"nat_lan": True}, token=token)
        assert status == 200, out
        wait_for(lambda: seen() == LAN, timeout=20, what="lan sees MADMIN's address")
        status, out = request("PATCH", path, {"nat_lan": False}, token=token)
        assert status == 200, out
        wait_for(lambda: seen() == address, timeout=20, what="NAT towards the LAN off again")
    finally:
        sh("sh", "-c", f"[ -f {pid} ] && kill $(cat {pid}); rm -f {pid}", check=False)
        sh("rm", "-f", conf, log, check=False)
        request("DELETE", path, token=token, timeout=180)


# -- IPsec site to site with a real peer ------------------------------------
#
# The peer is a second charon in the wan namespace, with its own
# strongswan.conf (STRONGSWAN_CONF) and vici socket; its site network
# 10.78.0.0/24 sits on a dummy interface there. swanctl runs unconfined: its
# AppArmor profile allows only /etc/swanctl and /run/charon.vici, which are
# MADMIN's.

PEER_DIR = "/run/e2e-ipsec"
PEER_SITE, PEER_SITE_NET = "10.78.0.1", "10.78.0.0/24"
IPSEC_PSK = "e2e-ipsec-psk-0123456789abcdef"
PQ_IKE = "aes256-sha256-x25519-ke1_mlkem768"
PQ_ESP = "aes256gcm16-x25519-ke1_mlkem768"

PEER_STRONGSWAN = f"""include /etc/strongswan.conf
charon-systemd {{
  journal {{ default = -1 }}
  filelog {{ peer {{ path = {PEER_DIR}/charon.log
                   default = 1
                   ike = 2 }} }}
  plugins {{ vici {{ socket = unix://{PEER_DIR}/charon.vici }} }}
}}
swanctl {{ socket = unix://{PEER_DIR}/charon.vici }}
"""

PEER_SWANCTL = f"""connections {{
  madmin {{
    version = 2
    local_addrs = {WAN_HOST}
    remote_addrs = {WAN}
    proposals = {PQ_IKE}, aes256-sha256-modp2048
    local {{ auth = psk
             id = {WAN_HOST} }}
    remote {{ auth = psk
              id = {WAN} }}
    children {{
      site {{
        local_ts = {PEER_SITE_NET}
        remote_ts = 10.77.1.0/24
        esp_proposals = {PQ_ESP}, aes256-sha256-modp2048
      }}
    }}
  }}
}}
secrets {{
  ike-madmin {{
    id-1 = {WAN}
    id-2 = {WAN_HOST}
    secret = "{IPSEC_PSK}"
  }}
}}
"""


def _peer(*args, check=True):
    """swanctl of the peer charon."""
    unconfined = ["aa-exec", "-p", "unconfined", "--"] if sh("test", "-d", "/sys/kernel/security/apparmor",
                                                                check=False).returncode == 0 else []
    return sh("env", f"STRONGSWAN_CONF={PEER_DIR}/strongswan.conf", "ip", "netns", "exec", "wan", *unconfined,
              "swanctl", *args, check=check)


def _peer_cleanup():
    sh("sh", "-c", f"[ -f {PEER_DIR}/pid ] && kill $(cat {PEER_DIR}/pid)", check=False)
    sh("ip", "netns", "exec", "wan", "ip", "link", "del", "site", check=False)
    sh("rm", "-rf", PEER_DIR, check=False)


@pytest.fixture
def ipsec_peer(net):
    _peer_cleanup()
    sh("mkdir", "-p", PEER_DIR)
    for name, text in (("strongswan.conf", PEER_STRONGSWAN), ("swanctl.conf", PEER_SWANCTL)):
        subprocess.run(["sudo", "-n", "tee", f"{PEER_DIR}/{name}"], input=text, text=True, capture_output=True,
                       check=True)
    sh("chmod", "600", f"{PEER_DIR}/swanctl.conf")
    for cmd in (["ip", "link", "add", "site", "type", "dummy"], ["ip", "addr", "add", f"{PEER_SITE}/24", "dev", "site"],
                ["ip", "link", "set", "site", "up"]):
        sh("ip", "netns", "exec", "wan", *cmd)
    server = subprocess.Popen(["sudo", "-n", "ip", "netns", "exec", "wan", "python3", "-c", SERVER, PEER_SITE, "18084"])
    # ip netns exec execs: the pid written is charon's
    charon = subprocess.Popen(["sudo", "-n", "sh", "-c",
                               f"echo $$ > {PEER_DIR}/pid; exec env STRONGSWAN_CONF={PEER_DIR}/strongswan.conf "
                               f"ip netns exec wan /usr/sbin/charon-systemd"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for(lambda: sh("test", "-S", f"{PEER_DIR}/charon.vici", check=False).returncode == 0, timeout=20,
             what="peer charon up")
    loaded = _peer("--load-all", "--file", f"{PEER_DIR}/swanctl.conf")
    assert "loaded connection 'madmin'" in loaded.stdout, loaded.stdout + loaded.stderr
    yield
    charon.terminate()
    server.terminate()
    _peer_cleanup()


def test_ipsec_site_to_site(token, ipsec_peer):
    """A tunnel to a real peer comes up from the API; the LAN and the peer's
    site reach each other with their own addresses (no NAT, MOD_IPSEC_NAT),
    through ESP; then the same tunnel with hybrid post-quantum key exchange
    (X25519 + ML-KEM-768, RFC 9370) for IKE and the Child SA."""
    base = "/api/modules/strongswan/tunnels"
    status, tunnel = request("POST", base, {"name": "e2es2s", "remote_address": WAN_HOST, "psk": IPSEC_PSK},
                             token=token)
    assert status == 200, tunnel
    path = f"{base}/{tunnel['id']}"

    def established():
        status, out = request("GET", f"{path}/status", token=token)
        assert status == 200, out
        return out if out["ike_state"] == "ESTABLISHED" and any(
            c.get("state") == "INSTALLED" for c in out["child_sas"]) else None

    def up(what):
        status, out = request("POST", f"{path}/start", token=token, timeout=60)
        assert status == 200, out
        try:
            wait_for(established, timeout=40, what=what)
        except AssertionError:
            print(sh("cat", f"{PEER_DIR}/charon.log", check=False).stdout[-6000:])
            print(sh("journalctl", "-u", "strongswan", "-n", "60", "--no-pager", check=False).stdout)
            raise

    def both_ways():
        # lan -> site: the peer sees the LAN host itself
        wait_for(lambda: fetch("lan", f"http://{PEER_SITE}:18084/") == LAN_HOST, timeout=30,
                 what="site sees the LAN host's own address")
        # site -> lan: the LAN host sees the peer's site address
        res = sh("ip", "netns", "exec", "wan", "curl", "-s", "--max-time", "3", "--interface", PEER_SITE,
                 f"http://{LAN_HOST}:18083/", check=False)
        assert res.returncode == 0 and res.stdout.strip() == PEER_SITE, res.stdout + res.stderr
        sas = _peer("--list-sas").stdout
        assert "site: #" in sas and "INSTALLED" in sas, sas
        return sas

    try:
        # the site is reachable only through the tunnel (a Child SA with
        # start_action trap would bring it up on the first packet)
        assert fetch("lan", f"http://{PEER_SITE}:18084/") is None
        status, child = request("POST", f"{path}/children",
                                {"name": "site", "local_ts": "10.77.1.0/24", "remote_ts": PEER_SITE_NET},
                                token=token)
        assert status == 200, child

        up("tunnel established (classic proposals)")
        sas = both_ways()
        assert "MODP_2048" in sas and "ML_KEM" not in sas, sas
        status, out = request("GET", f"{path}/status", token=token)
        assert sum(c["bytes_in"] for c in out["child_sas"]) > 0, out

        # Hybrid post-quantum key exchange, IKE and Child SA
        status, out = request("PATCH", path, {"ike_proposal": PQ_IKE}, token=token)
        assert status == 200, out
        status, out = request("PUT", f"{path}/children/{child['id']}", {"esp_proposal": PQ_ESP}, token=token)
        assert status == 200, out
        status, out = request("POST", f"{path}/stop", token=token, timeout=60)
        assert status == 200, out
        wait_for(lambda: "madmin:" not in _peer("--list-sas").stdout, timeout=30, what="peer SA gone")
        up("tunnel established (ML-KEM)")
        sas = both_ways()
        ike = next(line for line in sas.splitlines() if "/PRF_" in line)
        assert "CURVE_25519/KE1_ML_KEM_768" in ike, sas
        # The first Child SA is made with IKE_AUTH, without a key exchange of
        # its own: a rekey runs the PFS one, which must be the hybrid too
        _peer("--rekey", "--child", "site")
        wait_for(lambda: "ESP:AES_GCM_16-256/CURVE_25519/KE1_ML_KEM_768" in _peer("--list-sas").stdout,
                 timeout=30, what="Child SA rekeyed with ML-KEM")
        both_ways()
    finally:
        request("DELETE", path, token=token, timeout=60)
