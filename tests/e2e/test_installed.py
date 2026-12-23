"""MADMIN installed by scripts/setup-madmin.sh on a clean Ubuntu 26.04
(.github/workflows/e2e.yml). The tests run in file order: install checks,
API smoke, firewall, modules (activate, restart, smoke again), restart.

The workflow turns DEBUG on after the install so that /api/openapi.json
lists every route the running instance serves.
"""
import time

import pytest

import json
import re
import subprocess

from madmin_client import login, request, restart_madmin, sh, upload, wait_for, wait_healthy

MODULES = ["dns", "dhcp", "wireguard", "openvpn", "strongswan", "reverseproxy"]

# GETs that stream, download or change state, or need a live peer
SKIP_PARTS = ("stream", "download", "export", "logout", "/qr", "/ws", "/manager-ticket")


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def input_chain():
    return sh("nft", "list", "chain", "inet", "madmin", "input").stdout


def input_rules():
    """The rule lines of the input chain, in order (counters dropped)."""
    out = []
    for line in input_chain().splitlines():
        text = re.sub(r"counter packets \d+ bytes \d+ ", "", line.strip())
        if text and not text.startswith(("table ", "chain ", "type ", "}", "policy ")):
            out.append(f" {text} ")
    return out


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

@pytest.mark.parametrize("unit", ["madmin", "madmind", "nginx", "postgresql"])
def test_unit_active(unit):
    assert sh("systemctl", "is-active", unit, check=False).stdout.strip() == "active"


def test_madmind_answers():
    """madmind (MADMIN 2) runs, answers on its socket, and the backend sees it."""
    out = sh("/opt/madmin/current/native/madmind", "health").stdout
    assert '"status":"ok"' in out, out
    mode = sh("stat", "-c", "%a %U", "/run/madmind/madmind.sock").stdout.split()
    assert mode == ["660", "root"], mode
    assert sh("stat", "-c", "%a %U:%G", "/run/madmind").stdout.split() == ["750", "root:madmin"]
    status, info = request("GET", "/api/system/madmind", token=login())
    assert status == 200 and info["available"] is True, info


def test_health_warmup_after_a_restart():
    """HTTP 200 all along (updater and installer rely on it), `warmup` in the text;
    a restart of madmind alone counts too."""
    out = restart_madmin()
    assert out["status"] == "warmup" and out["database"] == "connected", out
    assert 200 < out["warmup_remaining_s"] <= 300, out
    time.sleep(15)
    before = wait_healthy()["warmup_remaining_s"]
    assert before < out["warmup_remaining_s"] - 10
    sh("systemctl", "restart", "madmind")
    time.sleep(7)
    assert wait_healthy()["warmup_remaining_s"] > before


def test_madmind_refuses_other_users():
    """Only root (and the uids/gids given to it) may talk to madmind."""
    res = subprocess.run(["sudo", "-n", "-u", "nobody", "/opt/madmin/current/native/madmind", "health"],
                         capture_output=True, text=True)
    assert res.returncode != 0


# -- the backend without privileges (2.38.0) -------------------------------

def _as(user, *cmd):
    return subprocess.run(["sudo", "-n", "-u", user, *cmd], capture_output=True, text=True)


def test_backend_runs_without_privileges():
    pid = sh("systemctl", "show", "-p", "MainPID", "--value", "madmin").stdout.strip()
    status = dict(l.split(":", 1) for l in sh("cat", f"/proc/{pid}/status").stdout.splitlines() if ":" in l)
    uid = sh("id", "-u", "madmin").stdout.strip()
    assert 0 < int(uid) < 1000 and set(status["Uid"].split()) == {uid}
    assert status["NoNewPrivs"].strip() == "1"
    for caps in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert int(status[caps], 16) == 0, caps


def test_backend_socket_only_for_nginx():
    """The application answers nginx and root on the socket; another user is
    refused, and the TCP port has the health check only."""
    path = "/run/madmin/uvicorn.sock"
    assert sh("stat", "-c", "%a %U:%G", path).stdout.split() == ["660", "madmin:www-data"]
    assert sh("stat", "-c", "%a %U:%G", "/run/madmin").stdout.split() == ["2750", "madmin:www-data"]
    curl = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}"]
    for user, code in (("www-data", "200"), ("nobody", "000")):
        assert _as(user, *curl, "--unix-socket", path, "http://localhost/api/health").stdout == code, user
    for url, code in (("/api/health", "200"), ("/api/auth/token", "503"), ("/", "503")):
        assert subprocess.run([*curl, f"http://127.0.0.1:8000{url}"], capture_output=True,
                              text=True).stdout == code, url


def test_files_of_the_backend():
    for path, want in (("/opt/madmin/etc", "750 root:madmin"), ("/opt/madmin/etc/madmin.env", "640 root:madmin"),
                       ("/opt/madmin/data", "750 madmin:madmin"), ("/opt/madmin/backups", "700 madmin:madmin"),
                       ("/opt/madmin/uploads", "755 madmin:madmin"), ("/opt/madmin/state", "700 root:root")):
        assert sh("stat", "-c", "%a %U:%G", path).stdout.strip() == want, path
    assert _as("nobody", "cat", "/opt/madmin/etc/madmin.env").returncode != 0
    # Nothing of the release, nor the updater, is the backend's to change
    owned = sh("find", "-P", "/opt/madmin/releases", "/opt/madmin/updater", "/opt/madmin/cron-scripts",
               "(", "-user", "madmin", "-o", "-group", "madmin", ")", "-print", "-quit").stdout
    assert owned == ""


def test_files_of_root_given_back_at_start():
    """What a version running as root left in the data directory (an update, a
    rollback and a new update) is the backend's after the next start; a link
    is not followed."""
    top = "/opt/madmin/data/e2e-owner"
    sh("mkdir", "-p", f"{top}/sub")
    try:
        sh("touch", f"{top}/sub/file")
        sh("ln", "-s", "/etc/hostname", f"{top}/link")
        restart_madmin()
        for path in (top, f"{top}/sub", f"{top}/sub/file", f"{top}/link"):
            assert sh("stat", "-c", "%U:%G", path).stdout.strip() == "madmin:madmin", path
        assert sh("stat", "-c", "%U:%G", "/etc/hostname").stdout.strip() == "root:root"
    finally:
        sh("rm", "-rf", top)


def test_manager_cli_works_as_madmin():
    """`python -m core.manager` is started by root and gives it up."""
    res = sh("sh", "-c", "cd /opt/madmin/current/backend && ../venv/bin/python -m core.manager status", check=False)
    assert "Non registrata" in res.stdout, res.stdout + res.stderr
    assert sh("find", "/opt/madmin/data", "-user", "root", "-print", "-quit").stdout == ""


def test_tools_work_in_the_sandbox(token):
    """`ip` as the backend runs it: the fast path's devices come from it."""
    assert "flowtable fastpath" in sh("nft", "list", "table", "inet", "madmin").stdout


def test_system_log_readable(token):
    """The journal, through the systemd-journal group."""
    status, out = request("GET", "/api/logs/system?lines=20", token=token)
    assert status == 200 and out, out


def test_health():
    wait_healthy(timeout=30)


def test_login_refuses_wrong_password():
    status, _ = request("POST", "/api/auth/token", {"username": "admin", "password": "Wrong-pass1!"}, form=True)
    assert status in (400, 401)


def test_api_requires_token():
    status, _ = request("GET", "/api/auth/me")
    assert status == 401


def test_reboot_needs_the_password(token):
    """"Riavvia firewall": a session alone is not enough (never the right
    password here: the runner must not reboot)."""
    status, _ = request("POST", "/api/system/reboot", {"password": "Wrong-pass1!"}, token=token)
    assert status == 403
    status, _ = request("POST", "/api/system/reboot", {}, token=token)
    assert status == 422
    status, host = request("GET", "/api/system/host", token=token)
    assert status == 200 and "reboot_required" in host and "kernel_newer" in host


def test_init_closed_after_install():
    status, _ = request("POST", "/api/auth/init", {"username": "x2", "password": "Another-pass1!"})
    assert status >= 400


def test_smoke_core(token):
    assert len(smoke(token)) > 30


# -- firewall --------------------------------------------------------------

def test_firewall_apply(token):
    status, out = request("POST", "/api/firewall/apply", token=token)
    assert status == 200, out
    rules = input_chain()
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
    table = sh("nft", "list", "table", "inet", "madmin").stdout
    assert "dport 443" in table and "@ao_" in table and "10.66.0.0/24" in table, table[-2000:]
    request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    request("DELETE", f"/api/firewall/addresses/{obj['id']}", token=token)


def test_written_address_refused(token):
    """Sources and destinations are objects: the API refuses a written address."""
    base = {"table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp", "port": "8443"}
    status, out = request("POST", "/api/firewall/rules", {**base, "source": "10.1.2.3"}, token=token)
    assert status == 422, out
    status, out = request("POST", "/api/firewall/rules", {**base, "destination": "10.1.2.0/24"}, token=token)
    assert status == 422, out


def test_imported_written_address_becomes_object(token):
    """A rule export from an older version still imports: its address becomes an object."""
    rules = [{"table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp",
              "port": "8444", "source": "10.88.0.7", "comment": "e2e-import"}]
    status, out = upload("/api/firewall/import", "file", "rules.json", json.dumps(rules).encode(), token=token)
    assert status == 200 and not out.get("errors"), out
    status, all_rules = request("GET", "/api/firewall/rules", token=token)
    rule = next(r for r in all_rules if r.get("comment") == "e2e-import")
    assert rule["source"] is None
    assert [r["name"] for r in rule["source_refs"]] == ["10.88.0.7"], rule["source_refs"]
    status, objs = request("GET", "/api/firewall/addresses", token=token)
    obj = next(o for o in objs if o["name"] == "10.88.0.7")
    assert obj["type"] == "cidr" and obj["value"] == "10.88.0.7/32"
    request("DELETE", f"/api/firewall/rules/{rule['id']}", token=token)
    request("DELETE", f"/api/firewall/addresses/{obj['id']}", token=token)


def test_input_builtins():
    """input: IPv6 out to its own chain, the jumps (gateway, modules),
    established, loopback, ..., implicit drop; the app always reaches itself."""
    lines = [l for l in input_rules() if not l.startswith(" jump ") and "MADMIN_IPV6" not in l]
    assert "MADMIN_BUILTIN_ESTABLISHED" in lines[0], lines
    assert 'iifname "lo"' in lines[1] and "MADMIN_BUILTIN_LOOPBACK" in lines[1] and " accept " in lines[1], lines
    assert "MADMIN_INPUT_IMPLICIT_DENY" in lines[-1] and " drop " in lines[-1], lines
    # the defaults no longer carry a loopback rule or a final DROP of their own
    assert sum('iifname "lo"' in l for l in lines) == 1, lines


def test_input_rules_listing(token):
    status, rules = request("GET", "/api/firewall/rules?chain=INPUT", token=token)
    assert status == 200, rules
    assert rules[-1]["id"] == "auto-input-implicit-deny", rules[-1]
    assert not any(r.get("in_interface") == "lo" for r in rules), rules


@pytest.mark.parametrize("table,chain,action", [
    ("filter", "OUTPUT", "ACCEPT"), ("nat", "OUTPUT", "DNAT"),
    ("mangle", "PREROUTING", "ACCEPT"), ("raw", "PREROUTING", "NOTRACK"),
])
def test_retired_chains_refused(token, table, chain, action):
    status, out = request("POST", "/api/firewall/rules", {
        "table_name": table, "chain": chain, "action": action, "protocol": "tcp", "port": "9999",
        "to_destination": "10.0.0.1" if action == "DNAT" else None,
    }, token=token)
    assert status in (400, 422), out


def test_retired_chains_absent():
    """Only the four managed hooks have a base chain in table inet madmin."""
    hooks = set(re.findall(r"type \w+ hook (\w+)", sh("nft", "list", "table", "inet", "madmin").stdout))
    assert hooks == {"input", "forward", "prerouting", "postrouting"}, hooks


def test_trace_loopback_and_implicit_drop(token):
    status, out = request("POST", "/api/firewall/trace", {
        "protocol": "tcp", "source": "127.0.0.1", "destination": "127.0.0.1", "dport": 5432,
    }, token=token)
    assert status == 200, out
    assert out["decision"] == {"auto": "loopback", "action": "ACCEPT"}, out


def test_shadow_analysis(token):
    """2.19.0: madmind finds the rules an earlier one makes useless, on the
    real IR (forward groups followed): a narrower INPUT accept below a wider
    one, and a port forward whose FORWARD companion a DROP policy decides."""
    wan = sh("ip", "-4", "route", "show", "default").stdout.split(" dev ")[1].split()[0]
    bodies = [
        {"table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp", "port": "9500:9510",
         "in_interface": wan, "comment": "e2e-shadow-wide"},
        {"table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp", "port": "9505",
         "in_interface": wan, "comment": "e2e-shadow-narrow"},
        {"table_name": "filter", "chain": "FORWARD", "action": "DROP", "in_interface": wan,
         "comment": "e2e-shadow-fwd-drop"},
        {"table_name": "nat", "chain": "PREROUTING", "action": "DNAT", "protocol": "tcp", "port": "9520",
         "in_interface": wan, "to_destination": "10.67.0.10:80", "comment": "e2e-shadow-pf"},
    ]
    created = {}
    try:
        for body in bodies:
            status, rule = request("POST", "/api/firewall/rules", {"enabled": True, **body}, token=token)
            assert status in (200, 201), (body["comment"], rule)
            created[body["comment"]] = rule["id"]
        status, rules = request("GET", "/api/firewall/rules", token=token)
        assert status == 200, rules
        by_id = {r["id"]: r for r in rules}
        narrow = by_id[created["e2e-shadow-narrow"]]
        assert narrow["shadow_kind"] == "redundant", narrow
        assert narrow["shadowed_by"] == created["e2e-shadow-wide"], narrow
        assert by_id[created["e2e-shadow-wide"]]["shadow_kind"] is None
        pf = by_id[created["e2e-shadow-pf"]]
        assert pf["forward_blocked_by"] == created["e2e-shadow-fwd-drop"], pf
        companion = by_id[f"auto-dnat-{created['e2e-shadow-pf']}"]
        assert companion["shadow_kind"] == "shadowed", companion
    finally:
        for rid in created.values():
            request("DELETE", f"/api/firewall/rules/{rid}", token=token)
        request("POST", "/api/firewall/apply", token=token)


def test_nft_preview(token):
    """The real ruleset, with objects, policy NAT, a port forward with hairpin
    and a REDIRECT, compiles for nftables and nft accepts the script."""
    wan = sh("ip", "-4", "route", "show", "default").stdout.split(" dev ")[1].split()[0]
    created = []
    status, obj = request("POST", "/api/firewall/addresses",
                          {"name": "e2e-nft-lan", "type": "cidr", "value": "10.67.0.0/24"}, token=token)
    assert status in (200, 201), obj
    rules = [
        {"table_name": "filter", "chain": "FORWARD", "action": "ACCEPT", "protocol": "tcp", "port": "80,443",
         "source_refs": [{"object_id": obj["id"]}], "out_interface": wan, "policy_nat": True,
         "comment": "e2e-nft-nat"},
        {"table_name": "nat", "chain": "PREROUTING", "action": "DNAT", "protocol": "tcp", "port": "8080",
         "in_interface": wan, "to_destination": "10.67.0.10:80", "hairpin": True, "comment": "e2e-nft-dnat"},
        {"table_name": "nat", "chain": "PREROUTING", "action": "REDIRECT", "protocol": "tcp", "port": "8081",
         "in_interface": wan, "to_ports": "7443", "comment": "e2e-nft-rdr"},
        {"table_name": "filter", "chain": "INPUT", "action": "REJECT", "protocol": "tcp", "port": "9000:9010",
         "reject_with": "tcp-reset", "limit_rate": "10/minute", "comment": "e2e-nft-reject"},
    ]
    try:
        for body in rules:
            status, rule = request("POST", "/api/firewall/rules", {"enabled": True, **body}, token=token)
            assert status in (200, 201), (body["comment"], rule)
            created.append(rule["id"])
        status, out = request("GET", "/api/firewall/preview/nft?include_ir=true", token=token)
        assert status == 200, out
        script = out["script"]
        assert script.startswith("table inet madmin\ndelete table inet madmin\n"), script[:200]
        assert 'iifname "lo" accept' in script
        assert "MADMIN_INPUT_IMPLICIT_DENY" in script and "MADMIN_IMPLICIT_DENY" in script
        for rid in created:
            assert f"ID_{rid}" in script, rid
        assert "ct mark set" in script and "masquerade" in script and "redirect to :7443" in script
        assert "dnat ip to 10.67.0.10:80" in script
        assert out["sets"] >= 1 and "10.67.0.0/24" in script
        res = subprocess.run(["sudo", "-n", "unshare", "-n", "nft", "-c", "-f", "-"],
                             input=script, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr + "\n" + script
    finally:
        for rid in created:
            request("DELETE", f"/api/firewall/rules/{rid}", token=token)
        request("DELETE", f"/api/firewall/addresses/{obj['id']}", token=token)


def test_config_versions(token):
    """Every change that reaches the firewall is a numbered version, with its author."""
    status, out = request("GET", "/api/config/versions?limit=500", token=token)
    assert status == 200 and out["total"] >= 1, out
    items = out["items"]
    numbers = [v["number"] for v in items]
    assert numbers == sorted(numbers, reverse=True) and len(set(numbers)) == len(numbers)
    by_admin = [v for v in items if v["author"] == "admin" and v["kind"] == "apply"]
    added = next(v for v in by_admin if v["summary"].get("firewall.rules", {}).get("added")
                 and "FORWARD ACCEPT e2e" in v["summary"]["firewall.rules"]["names"])
    status, d = request("GET", f"/api/config/versions/{added['number']}/diff", token=token)
    assert status == 200 and d["against"] == added["parent"], d
    assert any(r.get("comment") == "e2e" for r in d["changes"]["firewall.rules"]["added"]), d
    status, full = request("GET", f"/api/config/versions/{added['number']}", token=token)
    assert status == 200 and "rules" in full["state"]["firewall"], full.keys()
    status, _ = request("GET", "/api/config/versions/999999", token=token)
    assert status == 404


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


def _nft_ident(name):
    out = re.sub(r"[^a-z0-9_]", "_", name.lower())[:64]
    return out if out and not out[0].isdigit() else f"x_{out}"[:64]


def _module_chains_nft(script):
    chains, current = {}, None
    for line in script.splitlines():
        line = line.strip()
        head = re.match(r"chain ((?:mod|wg|ovpn|ipsec)_\S+) \{", line)
        if head:
            current = head.group(1)
            chains[current] = (0, [])
        elif line == "}":
            current = None
        elif current:
            count, jumps = chains[current]
            target = re.search(r"jump (\S+)", line)
            chains[current] = (count + 1, sorted(jumps + ([target.group(1)] if target else [])))
    return {k: v for k, v in chains.items() if v[0]}


def test_module_firewall_ir(token):
    """The modules' firewall (hooks/firewall_ir.py) compiles, nft accepts it,
    and the module changes reach the loaded table without an apply: same
    chains, same number of rules, same jumps as the preview. (Up to 2.10
    this compared with the modules' iptables code: identical.)"""
    created = []
    base = "/api/modules/wireguard/instances"
    status, inst = request("POST", base, {"name": "e2e", "port": 51999, "subnet": "10.199.0.0/24"}, token=token)
    assert status == 201, inst
    iid = inst["id"]
    created.append(f"{base}/{iid}")
    status, out = request("POST", f"{base}/{iid}/start", token=token)
    print("wireguard start:", status, out)
    status, client = request("POST", f"{base}/{iid}/clients",
                             {"name": "e2ec", "allowed_ips": "10.50.0.0/24", "remote_lans": ["172.30.0.0/24"]},
                             token=token)
    assert status == 201, client
    status, group = request("POST", f"{base}/{iid}/groups", {"name": "staff"}, token=token)
    assert status == 201, group
    status, out = request("POST", f"{base}/{iid}/groups/{group['id']}/rules",
                          {"action": "DROP", "protocol": "tcp", "port": "22", "destination": "10.50.0.0/24"},
                          token=token)
    assert status == 201, out
    status, out = request("POST", f"{base}/{iid}/groups/{group['id']}/members?client_id={client['id']}", token=token)
    assert status == 201, out

    ovpn = "/api/modules/openvpn/instances"
    status, oinst = request("POST", ovpn, {"name": "e2eo", "port": 51194, "subnet": "10.198.0.0/24",
                                           "tunnel_mode": "split", "routes": [{"network": "192.168.77.0/24"}]},
                            token=token, timeout=600)
    assert status == 201, oinst
    oid = oinst["id"]
    created.append(f"{ovpn}/{oid}")
    status, out = request("POST", f"{ovpn}/{oid}/start", token=token)
    print("openvpn start:", status, out)
    status, oclient = request("POST", f"{ovpn}/{oid}/clients", {"name": "e2eoc", "remote_lans": ["172.31.0.0/24"]},
                              token=token, timeout=300)
    assert status == 201, oclient
    status, ogroup = request("POST", f"{ovpn}/{oid}/groups", {"name": "ops"}, token=token)
    assert status == 201, ogroup
    status, out = request("POST", f"{ovpn}/{oid}/groups/{ogroup['id']}/rules",
                          {"action": "DROP", "protocol": "tcp", "port": "3389", "destination": "192.168.77.0/24"},
                          token=token)
    assert status == 201, out
    status, out = request("POST", f"{ovpn}/{oid}/groups/{ogroup['id']}/members?client_id={oclient['id']}",
                          token=token)
    assert status == 201, out

    ipsec = "/api/modules/strongswan/tunnels"
    status, tunnel = request("POST", ipsec, {"name": "e2e", "remote_address": "203.0.113.9",
                                             "psk": "e2e-psk-0123456789abcdef"}, token=token)
    assert status == 200, tunnel
    created.append(f"{ipsec}/{tunnel['id']}")
    status, child = request("POST", f"{ipsec}/{tunnel['id']}/children",
                            {"name": "lan", "local_ts": "192.168.199.0/24", "remote_ts": "10.199.50.0/24"}, token=token)
    assert status == 200, child
    status, out = request("POST", f"{ipsec}/{tunnel['id']}/children/{child['id']}/firewall/rules",
                          {"child_sa_id": child["id"], "direction": "in", "action": "ACCEPT", "protocol": "tcp",
                           "port": "443", "description": "e2e https"}, token=token)
    assert status == 200, out
    try:
        status, out = request("GET", "/api/firewall/preview/nft", token=token)
        assert status == 200, out
        script = out["script"]
        res = subprocess.run(["sudo", "-n", "unshare", "-n", "nft", "-c", "-f", "-"],
                             input=script, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr + "\n" + script
        nft = _module_chains_nft(script)
        assert "mod_ipsec_forward" in nft and "mod_ipsec_nat" in nft, sorted(nft)
        assert any(k.startswith("ovpn_") for k in nft), sorted(nft)
        assert any(k.startswith("wg_") for k in nft), sorted(nft)

        def live_matches():
            live = _module_chains_nft(sh("nft", "list", "table", "inet", "madmin").stdout)
            return live == nft or None
        wait_for(live_matches, timeout=20, what="module chains loaded as in the preview")
    finally:
        for path in reversed(created):
            request("DELETE", path, token=token)


# -- WireGuard through madmind (2.20.0) -----------------------------------

WG_HOST, WG_PEER = "10.196.0.1", "10.196.0.2"


def _wg_ns_cleanup():
    sh("ip", "netns", "del", "wgc", check=False)
    sh("ip", "link", "del", "e2ewg", check=False)
    sh("rm", "-f", "/etc/wireguard/e2e.key", "/etc/wireguard/e2e.psk", check=False)


@pytest.fixture
def wg_ns():
    """A namespace on a veth pair, its own WireGuard device wg0 (keys under
    /etc/wireguard: the wg AppArmor profile of 26.04 reads nothing else)."""
    _wg_ns_cleanup()
    sh("ip", "netns", "add", "wgc")
    sh("ip", "link", "add", "e2ewg", "type", "veth", "peer", "name", "eth0", "netns", "wgc")
    sh("ip", "addr", "add", f"{WG_HOST}/24", "dev", "e2ewg")
    sh("ip", "link", "set", "e2ewg", "up")
    for cmd in (["ip", "addr", "add", f"{WG_PEER}/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"],
                ["ip", "link", "set", "lo", "up"], ["ip", "link", "add", "wg0", "type", "wireguard"]):
        sh("ip", "netns", "exec", "wgc", *cmd)
    yield
    _wg_ns_cleanup()


def _ns_wg(*args):
    return sh("ip", "netns", "exec", "wgc", "wg", *args)


def _put_key(name, value):
    subprocess.run(["sudo", "-n", "tee", f"/etc/wireguard/{name}"], input=value + "\n", text=True,
                   capture_output=True, check=True)
    sh("chmod", "600", f"/etc/wireguard/{name}")


def _profile(text):
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def test_wireguard_server_tunnel(token, wg_ns):
    """A server instance comes up through madmind (no wg-quick), a peer in a
    namespace completes a handshake with a client profile from the API, a
    second client does not drop the first one's session, the interface comes
    back when madmind starts again, stop removes it."""
    base = "/api/modules/wireguard/instances"
    status, inst = request("POST", base, {"name": "e2etun", "port": 51997, "subnet": "10.197.0.0/24"}, token=token)
    assert status == 201, inst
    iid, iface = inst["id"], inst["interface"]
    try:
        status, out = request("PATCH", f"{base}/{iid}", {"endpoint": WG_HOST}, token=token)
        assert status == 200, out
        status, out = request("POST", f"{base}/{iid}/start", token=token)
        assert status == 200 and out["status"] == "running", out
        link = sh("ip", "-d", "link", "show", iface).stdout
        assert "wireguard" in link, link
        assert not sh("systemctl", "is-active", f"wg-quick@{iface}", check=False).stdout.strip() == "active"

        status, client = request("POST", f"{base}/{iid}/clients", {"name": "peer1"}, token=token)
        assert status == 201, client
        status, text = request("GET", f"{base}/{iid}/clients/peer1/config", token=token)
        assert status == 200, text
        prof = _profile(text)
        _put_key("e2e.key", prof["PrivateKey"])
        _put_key("e2e.psk", prof["PresharedKey"])
        _ns_wg("set", "wg0", "private-key", "/etc/wireguard/e2e.key", "peer", prof["PublicKey"],
               "preshared-key", "/etc/wireguard/e2e.psk", "endpoint", prof["Endpoint"],
               "allowed-ips", "10.197.0.0/24", "persistent-keepalive", "1")
        sh("ip", "netns", "exec", "wgc", "ip", "addr", "add", prof["Address"], "dev", "wg0")
        sh("ip", "netns", "exec", "wgc", "ip", "link", "set", "wg0", "up")
        sh("ip", "netns", "exec", "wgc", "ip", "route", "add", "10.197.0.0/24", "dev", "wg0")

        def connected():
            sh("ip", "netns", "exec", "wgc", "ping", "-c1", "-W1", "10.197.0.1", check=False)
            status, clients = request("GET", f"{base}/{iid}/clients", token=token)
            return status == 200 and any(c["name"] == "peer1" and c["is_connected"] for c in clients)
        wait_for(connected, timeout=30, what="handshake of peer1")
        ping = sh("ip", "netns", "exec", "wgc", "ping", "-c2", "-W2", "10.197.0.1", check=False)
        assert ping.returncode == 0, ping.stdout + ping.stderr

        # A second client is added by difference: peer1 keeps its session
        before = _ns_wg("show", "wg0", "latest-handshakes").stdout.split()
        status, out = request("POST", f"{base}/{iid}/clients", {"name": "peer2"}, token=token)
        assert status == 201, out
        assert sh("wg", "show", iface, "peers").stdout.count("=") == 2
        after = _ns_wg("show", "wg0", "latest-handshakes").stdout.split()
        assert int(after[1]) >= int(before[1]) > 0, (before, after)
        ping = sh("ip", "netns", "exec", "wgc", "ping", "-c1", "-W2", "10.197.0.1", check=False)
        assert ping.returncode == 0, ping.stdout

        # madmind brings its last set back when it starts (boot)
        sh("ip", "link", "del", iface)
        sh("systemctl", "restart", "madmind")
        wait_for(lambda: sh("ip", "link", "show", iface, check=False).returncode == 0, timeout=30,
                 what="interface brought back by madmind")
        state = sh("stat", "-c", "%a", "/var/lib/madmind/wireguard.json").stdout.strip()
        assert state == "600", state
        # 2.26.0: the keys are sealed in the database and in madmind's state
        assert sh("head", "-c", "11", "/var/lib/madmind/wireguard.json").stdout == "mms1-state\n"
        assert prof["PrivateKey"] not in sh("cat", "/var/lib/madmind/wireguard.json").stdout
        rows = _db(f"SELECT private_key FROM wg_instance WHERE id = '{iid}' "
                   "UNION ALL SELECT private_key || ' ' || preshared_key FROM wg_client "
                   f"WHERE instance_id = '{iid}'")
        assert rows and all(v.startswith("mms1.") for r in rows for v in r.split()), rows
        assert prof["PrivateKey"] not in "".join(rows)
        assert sh("stat", "-c", "%a %U", "/var/lib/madmind/secrets.key").stdout.strip() == "600 root"
        wait_healthy()

        status, out = request("POST", f"{base}/{iid}/stop", token=token)
        assert status == 200 and out["status"] == "stopped", out
        assert sh("ip", "link", "show", iface, check=False).returncode != 0
    finally:
        request("DELETE", f"{base}/{iid}", token=token)
    assert sh("ip", "link", "show", iface, check=False).returncode != 0


def test_wireguard_client_instance(token, wg_ns):
    """An imported profile (MADMIN as a peer of an upstream server): the
    namespace is the server; the tunnel, its route and its DNS server
    (systemd-resolved) come from the profile."""
    server_priv = sh("wg", "genkey").stdout.strip()
    _put_key("e2e.key", server_priv)
    server_pub = subprocess.run(["wg", "pubkey"], input=server_priv, capture_output=True, text=True).stdout.strip()
    _ns_wg("set", "wg0", "private-key", "/etc/wireguard/e2e.key", "listen-port", "51996")
    sh("ip", "netns", "exec", "wgc", "ip", "addr", "add", "10.195.0.1/24", "dev", "wg0")
    sh("ip", "netns", "exec", "wgc", "ip", "link", "set", "wg0", "up")

    my_priv = sh("wg", "genkey").stdout.strip()
    my_pub = subprocess.run(["wg", "pubkey"], input=my_priv, capture_output=True, text=True).stdout.strip()
    _ns_wg("set", "wg0", "peer", my_pub, "allowed-ips", "10.195.0.2/32,10.194.0.0/24")
    profile = (f"[Interface]\nPrivateKey = {my_priv}\nAddress = 10.195.0.2/32\nDNS = 10.195.0.1\n\n"
               f"[Peer]\nPublicKey = {server_pub}\nEndpoint = {WG_PEER}:51996\n"
               f"AllowedIPs = 10.195.0.0/24, 10.193.0.0/24\nPersistentKeepalive = 1\n")
    status, out = _import(profile, token)
    assert status == 200 and out["status"] == "running", out
    iid, iface = out["id"], out["interface"]
    try:
        def up():
            ping = sh("ping", "-c1", "-W1", "10.195.0.1", check=False)
            return ping.returncode == 0
        wait_for(up, timeout=30, what="tunnel to the upstream server")
        routes = sh("ip", "route", "show", "dev", iface).stdout
        assert "10.193.0.0/24" in routes, routes
        dns = sh("resolvectl", "dns", iface, check=False).stdout
        assert "10.195.0.1" in dns, dns
        status, st = request("GET", f"/api/modules/wireguard/instances/{iid}/upstream-status", token=token)
        assert status == 200 and st["interface_up"] and st["connected"], st
    finally:
        request("DELETE", f"/api/modules/wireguard/instances/{iid}", token=token)
    assert sh("ip", "link", "show", iface, check=False).returncode != 0


def _import(profile, token):
    """POST /instances/import as multipart with the name field."""
    import json as _json
    import urllib.error
    import urllib.request as _ur
    from madmin_client import BASE, _CTX
    boundary = "----madmin-e2e-wg"
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\ne2eup\r\n".encode(),
        (f"--{boundary}\r\nContent-Disposition: form-data; name=\"config\"; filename=\"up.conf\"\r\n"
         "Content-Type: application/octet-stream\r\n\r\n").encode() + profile.encode() + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    req = _ur.Request(BASE + "/api/modules/wireguard/instances/import", data=b"".join(parts), method="POST",
                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                               "Authorization": f"Bearer {token}"})
    try:
        with _ur.urlopen(req, context=_CTX, timeout=120) as resp:
            return resp.status, _json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


# -- OpenVPN through madmind (2.22.0) -------------------------------------

OVPN_HOST, OVPN_PEER = "10.191.0.1", "10.191.0.2"
OVPN_PEER_CONF = "/etc/openvpn/e2e-peer.ovpn"
OVPN_PEER_PID = "/run/e2e-ovpn-peer.pid"
OVPN_UP_PID = "/run/e2e-ovpn-upstream.pid"


def _ovpn_ns_cleanup():
    for pid in (OVPN_PEER_PID, OVPN_UP_PID):
        sh("sh", "-c", f"[ -f {pid} ] && kill $(cat {pid}); rm -f {pid}", check=False)
    sh("ip", "netns", "del", "ovc", check=False)
    sh("ip", "link", "del", "e2eovpn", check=False)
    sh("rm", "-f", OVPN_PEER_CONF, "/var/log/openvpn/e2e-peer.log", check=False)


@pytest.fixture
def ovpn_ns():
    """A namespace on a veth pair, where an OpenVPN client runs with a profile
    downloaded from the API."""
    _ovpn_ns_cleanup()
    sh("ip", "netns", "add", "ovc")
    sh("ip", "link", "add", "e2eovpn", "type", "veth", "peer", "name", "eth0", "netns", "ovc")
    sh("ip", "addr", "add", f"{OVPN_HOST}/24", "dev", "e2eovpn")
    sh("ip", "link", "set", "e2eovpn", "up")
    for cmd in (["ip", "addr", "add", f"{OVPN_PEER}/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"],
                ["ip", "link", "set", "lo", "up"]):
        sh("ip", "netns", "exec", "ovc", *cmd)
    yield
    _ovpn_ns_cleanup()


def _ovpn_connected(base, iid, name, token):
    status, clients = request("GET", f"{base}/{iid}/clients", token=token)
    assert status == 200, clients
    return any(c["name"] == name and c["is_connected"] for c in clients)


def _unit_active(unit):
    return sh("systemctl", "is-active", unit, check=False).stdout.strip() == "active"


def test_openvpn_server_tunnel(token, ovpn_ns):
    """A server instance runs from the configuration madmind writes; a client
    in a namespace connects with its profile from the API and gets the address
    of its CCD file (with the subnet's mask); a revoked client is disconnected
    at once; madmind starts the unit again when it starts (boot); stop and
    delete through madmind."""
    base = "/api/modules/openvpn/instances"
    status, inst = request("POST", base, {"name": "e2eovpn", "port": 51195, "subnet": "10.192.0.0/25",
                                          "tunnel_mode": "split", "routes": [{"network": "192.168.76.0/24"}]},
                           token=token, timeout=600)
    assert status == 201, inst
    iid = inst["id"]
    unit = f"openvpn-server@{iid}"
    conf = f"/etc/openvpn/server/{iid}.conf"
    try:
        status, out = request("PATCH", f"{base}/{iid}", {"endpoint": OVPN_HOST}, token=token)
        assert status == 200, out
        text = sh("cat", conf).stdout
        assert "Written by madmind" in text and "server 10.192.0.0 255.255.255.128" in text, text
        assert 'push "route 192.168.76.0 255.255.255.0"' in text, text
        assert sh("stat", "-c", "%a", conf).stdout.strip() == "600"
        # 2.27.0: the PKI is made by madmind and kept in the database, keys sealed
        row = _db(f"SELECT ca_key || ' ' || server_key || ' ' || tls_server_key FROM ovpn_instance WHERE id = '{iid}'")
        stored = "".join(row)
        assert "PRIVATE KEY" not in stored and ".ovpn_ca_key." in stored and ".ovpn_server_key." in stored, stored[:200]
        sdir = f"/etc/openvpn/server/{iid}"
        modes = {n: sh("stat", "-c", "%a", f"{sdir}/{n}").stdout.strip()
                 for n in ("ca.crt", "server.crt", "server.key", "tls-crypt-v2.key", "crl.pem")}
        assert modes == {"ca.crt": "644", "server.crt": "644", "server.key": "600", "tls-crypt-v2.key": "600",
                         "crl.pem": "644"}, modes
        assert sh("stat", "-c", "%a", sdir).stdout.strip() == "755"
        assert "PRIVATE KEY" in sh("cat", f"{sdir}/server.key").stdout
        verify = sh("openssl", "verify", "-CAfile", f"{sdir}/ca.crt", "-crl_check", "-CRLfile", f"{sdir}/crl.pem",
                    f"{sdir}/server.crt", check=False)
        assert verify.returncode == 0, verify.stdout + verify.stderr
        assert sh("test", "-e", f"{sdir}/easy-rsa", check=False).returncode != 0

        status, out = request("POST", f"{base}/{iid}/start", token=token, timeout=180)
        assert status == 200 and out["status"] == "running", out
        assert _unit_active(unit)

        status, client = request("POST", f"{base}/{iid}/clients", {"name": "peer1"}, token=token, timeout=300)
        assert status == 201, client
        ip = client["allocated_ip"].split("/")[0]
        ccd = sh("cat", f"/etc/openvpn/server/{iid}/ccd/peer1").stdout
        assert ccd.strip() == f"ifconfig-push {ip} 255.255.255.128", ccd
        assert sh("stat", "-c", "%a", f"/etc/openvpn/server/{iid}/ccd").stdout.strip() == "755"

        status, profile = request("GET", f"{base}/{iid}/clients/peer1/config", token=token)
        assert status == 200 and isinstance(profile, str) and f"remote {OVPN_HOST}" in profile, profile
        subprocess.run(["sudo", "-n", "tee", OVPN_PEER_CONF], input=profile, text=True, capture_output=True,
                       check=True)
        sh("chmod", "600", OVPN_PEER_CONF)
        sh("ip", "netns", "exec", "ovc", "openvpn", "--config", OVPN_PEER_CONF, "--daemon", "e2e-peer",
           "--writepid", OVPN_PEER_PID, "--log", "/var/log/openvpn/e2e-peer.log")

        def connected():
            return _ovpn_connected(base, iid, "peer1", token)
        try:
            wait_for(connected, timeout=60, what="peer1 connected")
        except AssertionError:
            print(sh("cat", "/var/log/openvpn/e2e-peer.log", check=False).stdout)
            print(sh("journalctl", "-u", unit, "-n", "50", "--no-pager", check=False).stdout)
            raise
        addr = sh("ip", "netns", "exec", "ovc", "ip", "-4", "addr", "show").stdout
        assert f"{ip}/25" in addr, addr
        ping = sh("ip", "netns", "exec", "ovc", "ping", "-c2", "-W2", "10.192.0.1", check=False)
        assert ping.returncode == 0, ping.stdout + ping.stderr

        # a second client: its CCD file only, peer1 stays connected (no restart)
        status, out = request("POST", f"{base}/{iid}/clients", {"name": "peer2"}, token=token, timeout=300)
        assert status == 201, out
        assert connected()

        # revoked: disconnected now (management kill), the CRL refuses it after;
        # the new CRL is read at the next connection: no restart
        serial = "".join(_db(f"SELECT cert_serial FROM ovpn_client WHERE instance_id = '{iid}' AND name = 'peer1'"))
        pid = sh("systemctl", "show", "-p", "MainPID", "--value", unit).stdout.strip()
        status, out = request("DELETE", f"{base}/{iid}/clients/peer1", token=token, timeout=300)
        assert status == 204, out
        wait_for(lambda: not connected(), timeout=20, what="peer1 disconnected")
        assert sh("test", "-e", f"/etc/openvpn/server/{iid}/ccd/peer1", check=False).returncode != 0
        crl = sh("openssl", "crl", "-in", f"{sdir}/crl.pem", "-noout", "-text").stdout
        assert serial and serial.strip().upper().lstrip("0") in crl.replace(":", "").upper(), crl
        time.sleep(5)
        assert not connected()
        assert sh("systemctl", "show", "-p", "MainPID", "--value", unit).stdout.strip() == pid

        # madmind starts the instance again when it starts (boot)
        sh("systemctl", "stop", unit)
        sh("systemctl", "restart", "madmind")
        wait_for(lambda: _unit_active(unit), timeout=60, what="unit started again by madmind")
        state = sh("stat", "-c", "%a", "/var/lib/madmind/openvpn.json").stdout.strip()
        assert state == "600", state
        wait_healthy()

        status, out = request("POST", f"{base}/{iid}/stop", token=token, timeout=180)
        assert status == 200 and out["status"] == "stopped", out
        assert not _unit_active(unit)
    finally:
        request("DELETE", f"{base}/{iid}", token=token, timeout=180)
    assert sh("test", "-e", conf, check=False).returncode != 0
    assert not _unit_active(unit)


def _ovpn_import(profile, token):
    """POST /instances/import (multipart: name, config)."""
    import json as _json
    import urllib.error
    import urllib.request as _ur
    from madmin_client import BASE, _CTX
    boundary = "----madmin-e2e-ovpn"
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\ne2eovup\r\n".encode(),
        (f"--{boundary}\r\nContent-Disposition: form-data; name=\"config\"; filename=\"up.ovpn\"\r\n"
         "Content-Type: application/octet-stream\r\n\r\n").encode() + profile.encode() + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    req = _ur.Request(BASE + "/api/modules/openvpn/instances/import", data=b"".join(parts), method="POST",
                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                               "Authorization": f"Bearer {token}"})
    try:
        with _ur.urlopen(req, context=_CTX, timeout=180) as resp:
            return resp.status, _json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def test_openvpn_client_instance(token, ovpn_ns):
    """An imported profile (MADMIN as a client of an upstream server). The
    upstream server runs in the namespace with the PKI of a MADMIN server
    instance (never started), which also issues the profile. madmind writes
    the profile files (key 0600, only the profile's remote, proto and blocks)
    and runs openvpn-client@; the state comes from its management socket."""
    base = "/api/modules/openvpn/instances"
    status, inst = request("POST", base, {"name": "e2eupstream", "port": 51196, "subnet": "10.190.0.0/24",
                                          "tunnel_mode": "split", "routes": [{"network": "192.168.75.0/24"}]},
                           token=token, timeout=600)
    assert status == 201, inst
    sid = inst["id"]
    pki = f"/etc/openvpn/server/{sid}"
    cid = None
    try:
        status, out = request("PATCH", f"{base}/{sid}", {"endpoint": OVPN_PEER}, token=token)
        assert status == 200, out
        status, out = request("POST", f"{base}/{sid}/clients", {"name": "branch"}, token=token, timeout=300)
        assert status == 201, out
        status, profile = request("GET", f"{base}/{sid}/clients/branch/config", token=token)
        assert status == 200 and f"remote {OVPN_PEER}" in profile, profile
        sh("ip", "netns", "exec", "ovc", "openvpn", "--dev", "tun", "--proto", "udp", "--local", OVPN_PEER,
           "--port", "51196", "--server", "10.189.0.0", "255.255.255.0", "--topology", "subnet",
           "--ca", f"{pki}/ca.crt", "--cert", f"{pki}/server.crt", "--key", f"{pki}/server.key", "--dh", "none",
           "--tls-crypt-v2", f"{pki}/tls-crypt-v2.key", "--keepalive", "10", "60",
           "--daemon", "e2e-upstream", "--writepid", OVPN_UP_PID, "--log", "/var/log/openvpn/e2e-upstream.log")

        status, out = _ovpn_import(profile + "\nscript-security 2\nup /bin/false\n", token)
        assert status == 200 and out["status"] == "running", out
        cid = out["id"]
        conf = sh("cat", f"/etc/openvpn/client/{cid}.conf").stdout
        assert f"remote {OVPN_PEER} 51196" in conf and "script-security" not in conf and "up /" not in conf, conf
        assert sh("stat", "-c", "%a", f"/etc/openvpn/client/{cid}/client.key").stdout.strip() == "600"

        def up():
            status, st = request("GET", f"{base}/{cid}/upstream-status", token=token)
            return status == 200 and st["connected"] and st
        try:
            st = wait_for(up, timeout=60, what="client instance connected upstream")
        except AssertionError:
            print(sh("cat", "/var/log/openvpn/e2e-upstream.log", check=False).stdout)
            print(sh("journalctl", "-u", f"openvpn-client@{cid}", "-n", "50", "--no-pager", check=False).stdout)
            raise
        assert st["systemd_active"] and st["tunnel_ip"].startswith("10.189.0."), st
        ping = sh("ping", "-c2", "-W2", "10.189.0.1", check=False)
        assert ping.returncode == 0, ping.stdout + ping.stderr
        # 2.26.0: the stored profile keeps its key sealed; madmind's state too
        stored = "".join(_db(f"SELECT imported_config FROM ovpn_instance WHERE id = '{cid}'"))
        assert "PRIVATE KEY" not in stored and ".ovpn_key." in stored, stored[:200]
        assert "PRIVATE KEY" not in sh("cat", "/var/lib/madmind/openvpn.json").stdout
    finally:
        if cid:
            request("DELETE", f"{base}/{cid}", token=token, timeout=180)
        sh("sh", "-c", f"[ -f {OVPN_UP_PID} ] && kill $(cat {OVPN_UP_PID}); rm -f {OVPN_UP_PID}", check=False)
        request("DELETE", f"{base}/{sid}", token=token, timeout=180)
        sh("rm", "-f", "/var/log/openvpn/e2e-upstream.log", check=False)
    if cid:
        assert sh("test", "-e", f"/etc/openvpn/client/{cid}", check=False).returncode != 0
        assert not _unit_active(f"openvpn-client@{cid}")


# -- strongSwan through madmind (2.21.0) -----------------------------------

def _swanctl_conns():
    return sh("swanctl", "--list-conns", check=False).stdout


def _ipsec_start(base, tid, token):
    """Start against a peer that never answers: charon either is still
    negotiating when madmind stops waiting (initiated) or has already given
    up on it ("No response from peer", with or without retransmits logged);
    the tunnel stays enabled either way."""
    status, out = request("POST", f"{base}/{tid}/start", token=token)
    if status == 500:
        assert out["detail"].startswith("No response from peer"), out
    else:
        assert status == 200 and out["status"] in ("initiated", "established"), out


def test_ipsec_through_madmind(token):
    """A tunnel reaches charon over VICI through madmind (no swanctl file):
    loaded with its Child SA once it has one, its key with it (start against
    an unreachable peer: negotiation still running, not a load error), gone
    from charon on stop, loaded again by madmind when charon restarts, unloaded
    on delete."""
    base = "/api/modules/strongswan/tunnels"
    status, tunnel = request("POST", base, {"name": "e2evici", "remote_address": "203.0.113.77",
                                            "psk": "e2e-vici-psk-0123456789"}, token=token)
    assert status == 200, tunnel
    tid = tunnel["id"]
    try:
        # 2.26.0: the PSK is stored sealed, not in the clear
        psk = _db(f"SELECT psk FROM ipsec_tunnel WHERE id = '{tid}'")
        assert psk and psk[0].startswith("mms1.") and ".ipsec_psk." in psk[0], psk
        status, child = request("POST", f"{base}/{tid}/children",
                                {"name": "lan", "local_ts": "192.168.198.0/24", "remote_ts": "10.198.0.0/24",
                                 "start_action": "none"}, token=token)
        assert status == 200, child
        conns = wait_for(lambda: (c := _swanctl_conns()) and "madmin_" in c and "10.198.0.0/24" in c and c,
                         timeout=20, what="connection loaded into charon")
        assert "203.0.113.77" in conns, conns
        assert not sh("sh", "-c", "ls /etc/swanctl/conf.d/madmin_* 2>/dev/null", check=False).stdout.strip()

        _ipsec_start(base, tid, token)
        status, st = request("GET", f"{base}/{tid}/status", token=token)
        assert status == 200 and st["ike_state"] in ("CONNECTING", "DISCONNECTED", "ESTABLISHED"), st

        status, out = request("POST", f"{base}/{tid}/stop", token=token)
        assert status == 200, out
        assert "10.198.0.0/24" not in _swanctl_conns()

        _ipsec_start(base, tid, token)
        sh("systemctl", "restart", "strongswan")
        wait_for(lambda: "10.198.0.0/24" in _swanctl_conns(), timeout=40,
                 what="connection loaded again after charon restarted")
    finally:
        request("DELETE", f"{base}/{tid}", token=token)
    wait_for(lambda: "10.198.0.0/24" not in _swanctl_conns(), timeout=20, what="connection unloaded")


def _db(query):
    """Rows of a query on MADMIN's database (one text column)."""
    out = sh("runuser", "-u", "postgres", "--", "psql", "-d", "madmin", "-Atc", query).stdout
    return [line for line in out.splitlines() if line]


def _dig(name, rtype="A"):
    return sh("dig", "@127.0.0.1", name, rtype, "+short", "+time=2", "+tries=1", check=False).stdout.strip()


def _serial(path):
    return next(line.split(";")[0].strip() for line in sh("cat", path).stdout.splitlines() if line.endswith("; serial"))


def test_dns_through_madmind(token):
    """named serves the files madmind writes: a zone and its records answer,
    a no-op apply leaves the serial alone, a change moves it and reloads; a
    record named-checkzone refuses is refused before it is committed; madmind
    starts named again when it starts (boot); stop; a deleted zone's file
    goes away."""
    base = "/api/modules/dns"
    zone_file = "/etc/bind/zones/db.e2e.lab"
    status, zone = request("POST", f"{base}/zones", {"name": "e2e.lab"}, token=token, timeout=120)
    assert status == 201, zone
    zid = zone["id"]
    try:
        status, rec = request("POST", f"{base}/zones/{zid}/records",
                              {"record_type": "A", "name": "www", "value": "10.77.0.5"}, token=token, timeout=120)
        assert status == 201, rec
        status, out = request("POST", f"{base}/start", token=token, timeout=180)
        assert status == 200, out
        assert _unit_active("named")
        try:
            wait_for(lambda: _dig("www.e2e.lab") == "10.77.0.5", timeout=30, what="www.e2e.lab answered")
        except AssertionError:
            print(sh("journalctl", "-u", "named", "-n", "50", "--no-pager", check=False).stdout)
            print(sh("journalctl", "-u", "madmind", "-n", "50", "--no-pager", check=False).stdout)
            raise

        for path in ("/etc/bind/named.conf.options", "/etc/bind/named.conf.local", zone_file):
            assert "Written by madmind" in sh("cat", path).stdout, path
            assert sh("stat", "-c", "%a", path).stdout.strip() == "644", path
        assert sh("stat", "-c", "%a", "/var/lib/madmind/dns.json").stdout.strip() == "600"

        serial = _serial(zone_file)
        status, out = request("POST", f"{base}/start", token=token, timeout=180)
        assert status == 200, out
        assert _serial(zone_file) == serial

        status, rec = request("POST", f"{base}/zones/{zid}/records",
                              {"record_type": "TXT", "name": "info", "value": 'e2e "quoted" text'},
                              token=token, timeout=120)
        assert status == 201 and rec["applied"], rec
        assert int(_serial(zone_file)) > int(serial)
        wait_for(lambda: "quoted" in _dig("info.e2e.lab", "TXT"), timeout=20, what="new record served (reload)")

        # CNAME next to an A record: valid on its own, refused by named-checkzone
        status, out = request("POST", f"{base}/zones/{zid}/records",
                              {"record_type": "CNAME", "name": "www", "value": "other.e2e.lab"},
                              token=token, timeout=120)
        assert status == 400 and "CNAME" in out["detail"], out
        status, recs = request("GET", f"{base}/zones/{zid}/records", token=token)
        assert status == 200 and not any(r["record_type"] == "CNAME" for r in recs), recs
        assert _dig("www.e2e.lab") == "10.77.0.5"

        # madmind starts named again when it starts (boot)
        sh("systemctl", "stop", "named")
        sh("systemctl", "restart", "madmind")
        wait_for(lambda: _unit_active("named"), timeout=60, what="named started again by madmind")
        wait_healthy()
        wait_for(lambda: _dig("www.e2e.lab") == "10.77.0.5", timeout=30, what="served after madmind restart")

        status, out = request("POST", f"{base}/stop", token=token, timeout=180)
        assert status == 200, out
        assert not _unit_active("named")
        status, st = request("GET", f"{base}/status", token=token)
        assert status == 200 and st["running"] is False and st["enabled"] is False, st
    finally:
        request("DELETE", f"{base}/zones/{zid}", token=token, timeout=120)
    assert sh("test", "-e", zone_file, check=False).returncode != 0
    assert "e2e.lab" not in sh("cat", "/etc/bind/named.conf.local").stdout


def test_dns_authority_and_reverse_zone(token):
    """2.40.0 (issues #7, #8): SOA and NS of a master zone as configured, glue
    only inside the zone, an inside name server without an address refused;
    a reverse zone answers PTR with no made-up loopback record."""
    base = "/api/modules/dns"
    zones = []
    try:
        status, zone = request("POST", f"{base}/zones", {
            "name": "e2e-auth.test", "soa_rname": "hostmaster@e2e-auth.test",
            "nameservers": json.dumps([{"name": "ns1.e2e-auth.test", "ipv4": "192.0.2.53"},
                                       {"name": "ns.example.net"}])}, token=token, timeout=120)
        assert status == 201, zone
        zones.append(zone["id"])
        status, out = request("POST", f"{base}/zones", {
            "name": "e2e-bad.test", "nameservers": json.dumps([{"name": "ns1.e2e-bad.test"}])},
            token=token, timeout=120)
        assert status == 400, out
        status, out = request("POST", f"{base}/zones", {
            "name": "e2e-bad.test", "nameservers": json.dumps([{"name": "ns.example.net", "ipv4": "192.0.2.1"}])},
            token=token, timeout=120)
        assert status == 400, out

        status, rev = request("POST", f"{base}/zones", {"name": "2.0.192.in-addr.arpa"}, token=token, timeout=120)
        assert status == 201, rev
        zones.append(rev["id"])
        status, rec = request("POST", f"{base}/zones/{rev['id']}/records",
                              {"record_type": "PTR", "name": "10", "value": "host.e2e-auth.test"},
                              token=token, timeout=120)
        assert status == 201, rec

        status, out = request("POST", f"{base}/start", token=token, timeout=180)
        assert status == 200, out
        wait_for(lambda: _dig("e2e-auth.test", "SOA").startswith("ns1.e2e-auth.test. hostmaster.e2e-auth.test."),
                 timeout=30, what="SOA as configured")
        assert sorted(_dig("e2e-auth.test", "NS").split()) == ["ns.example.net.", "ns1.e2e-auth.test."]
        assert _dig("ns1.e2e-auth.test") == "192.0.2.53"
        assert _dig("ns.example.net.e2e-auth.test") == ""
        assert sh("dig", "@127.0.0.1", "-x", "192.0.2.10", "+short", "+time=2", "+tries=1",
                  check=False).stdout.strip() == "host.e2e-auth.test."
        assert _dig("2.0.192.in-addr.arpa", "NS") == "localhost."
        reverse_file = sh("cat", "/etc/bind/zones/db.2.0.192.in-addr.arpa").stdout
        assert "127.0.0.1" not in reverse_file and " A " not in reverse_file, reverse_file
        for path in ("/etc/bind/zones/db.e2e-auth.test", "/etc/bind/zones/db.2.0.192.in-addr.arpa"):
            name = path.rsplit("db.", 1)[1]
            assert sh("named-checkzone", name, path, check=False).returncode == 0, path
        assert sh("named-checkconf", "-z", check=False).returncode == 0
    finally:
        request("POST", f"{base}/stop", token=token, timeout=180)
        for zid in zones:
            request("DELETE", f"{base}/zones/{zid}", token=token, timeout=120)


def test_dns_listens_on_a_tunnel(token):
    """2.40.0 (issue #6): a WireGuard interface is listed and listened on; its
    address is picked up when it comes, without a save; port 53 opens on the
    chosen interfaces only."""
    base = "/api/modules/dns"
    options = "/etc/bind/named.conf.options"
    dev, addr = "wg77", "10.77.60.1"
    sh("ip", "link", "del", dev, check=False)
    sh("ip", "link", "add", dev, "type", "wireguard")
    sh("ip", "link", "set", dev, "up")
    status, before = request("GET", f"{base}/settings", token=token)
    keep = {k: before[k] for k in ("mode", "listen_interfaces", "system_forwarders",
                                   "allow_query", "dnssec_validation")}
    try:
        sh("ip", "addr", "add", "10.77.61.1/24", "dev", dev)
        status, ifaces = request("GET", f"{base}/interfaces", token=token)
        assert status == 200 and dev in [i["name"] for i in ifaces], ifaces
        sh("ip", "addr", "flush", "dev", dev)
        status, out = request("PUT", f"{base}/settings", dict(keep, listen_interfaces=json.dumps([dev])),
                              token=token, timeout=120)
        assert status == 200, out
        status, out = request("POST", f"{base}/start", token=token, timeout=180)
        assert status == 200, out
        assert "listen-on { 127.0.0.1; };" in sh("cat", options).stdout
        wait_for(lambda: f'iifname "{dev}" udp dport 53' in sh("nft", "list", "chain", "inet", "madmin",
                                                                 "mod_dns_input").stdout,
                 timeout=30, what="port 53 open on the tunnel only")
        sh("ip", "addr", "add", f"{addr}/24", "dev", dev)
        wait_for(lambda: f"listen-on {{ 127.0.0.1; {addr}; }};" in sh("cat", options).stdout,
                 timeout=60, what="address of the tunnel listened on")
        wait_for(lambda: sh("dig", f"@{addr}", "localhost", "+short", "+time=2", "+tries=1",
                            check=False).returncode == 0, timeout=30, what="named answering on the tunnel")
    finally:
        request("POST", f"{base}/stop", token=token, timeout=180)
        request("PUT", f"{base}/settings", keep, token=token, timeout=120)
        sh("ip", "link", "del", dev, check=False)


def test_dns_settings_round_trip(token):
    """2.38.1 (issue #5): a custom query ACL and the listener choice are kept
    as saved across unchanged saves; chosen interfaces without an address
    listen on 127.0.0.1 only, never on any; a refused value changes nothing."""
    base = "/api/modules/dns"
    options = "/etc/bind/named.conf.options"
    status, before = request("GET", f"{base}/settings", token=token)
    assert status == 200, before
    keep = {k: before[k] for k in ("mode", "listen_interfaces", "system_forwarders",
                                   "allow_query", "dnssec_validation")}
    wanted = dict(keep, allow_query="192.0.2.0/24; 198.51.100.7/32",
                  listen_interfaces='["e2eabsent0"]')
    try:
        for _ in range(2):
            status, out = request("PUT", f"{base}/settings", wanted, token=token, timeout=120)
            assert status == 200, out
            status, got = request("GET", f"{base}/settings", token=token)
            assert got["allow_query"] == wanted["allow_query"], got
            assert got["listen_interfaces"] == wanted["listen_interfaces"], got
        conf = sh("cat", options).stdout
        assert "listen-on { 127.0.0.1; };" in conf, conf
        assert "allow-query { 192.0.2.0/24; 198.51.100.7; };" in conf, conf

        status, out = request("PUT", f"{base}/settings", dict(wanted, allow_query="10.0.0.0/33"), token=token)
        assert status == 422, out
        status, got = request("GET", f"{base}/settings", token=token)
        assert got["allow_query"] == wanted["allow_query"], got
        assert sh("cat", options).stdout == conf
    finally:
        request("PUT", f"{base}/settings", keep, token=token, timeout=120)


# -- DHCP through madmind, Kea (2.24.0) -----------------------------------

DHCP_HOST, DHCP_MAC = "10.77.50.1", "aa:bb:cc:dd:50:02"
KEA_CONF = "/etc/kea/kea-dhcp4.conf"


def _dhcp_ns_cleanup():
    sh("ip", "netns", "del", "dhc", check=False)
    sh("ip", "link", "del", "e2edhcp", check=False)


@pytest.fixture
def dhcp_ns():
    """A namespace on a veth pair: the client side, with a known MAC."""
    _dhcp_ns_cleanup()
    sh("ip", "netns", "add", "dhc")
    sh("ip", "link", "add", "e2edhcp", "type", "veth", "peer", "name", "eth0", "netns", "dhc")
    sh("ip", "addr", "add", f"{DHCP_HOST}/24", "dev", "e2edhcp")
    sh("ip", "link", "set", "e2edhcp", "up")
    for cmd in (["ip", "link", "set", "eth0", "address", DHCP_MAC], ["ip", "link", "set", "eth0", "up"],
                ["ip", "link", "set", "lo", "up"]):
        sh("ip", "netns", "exec", "dhc", *cmd)
    yield
    _dhcp_ns_cleanup()


def _dhcp_lease():
    """A DHCP exchange from the namespace (busybox udhcpc, nothing
    configured): the address offered, or None."""
    out = sh("ip", "netns", "exec", "dhc", "busybox", "udhcpc", "-i", "eth0", "-n", "-q", "-f", "-t", "6",
             "-T", "2", "-s", "/bin/true", check=False)
    m = re.search(r"lease of (\d+\.\d+\.\d+\.\d+) obtained", out.stdout + out.stderr)
    return m and m.group(1)


def test_dhcp_through_madmind(token, dhcp_ns):
    """Kea serves the configuration madmind writes: a client in a namespace
    gets an address of the pool, its lease is listed from Kea; a reservation
    is served after the reload; an option Kea would refuse is refused by the
    API; madmind starts Kea again when it starts (boot); stop; the subnet
    deleted leaves the file."""
    base = "/api/modules/dhcp"
    status, subnet = request("POST", f"{base}/subnets", {
        "name": "e2e", "network": "10.77.50.0/24", "range_start": "10.77.50.100", "range_end": "10.77.50.150",
        "gateway": DHCP_HOST, "dns_servers": DHCP_HOST, "interface": "e2edhcp"}, token=token, timeout=120)
    assert status == 201, subnet
    sid = subnet["id"]
    try:
        status, out = request("POST", f"{base}/start", token=token, timeout=180)
        assert status == 200, out
        assert _unit_active("kea-dhcp4-server")
        assert not _unit_active("isc-dhcp-server")
        text = sh("cat", KEA_CONF).stdout
        assert text.startswith("// Written by madmind") and '"interface": "e2edhcp"' in text, text
        assert sh("stat", "-c", "%a", KEA_CONF).stdout.strip() == "644"
        assert sh("stat", "-c", "%a", "/var/lib/madmind/dhcp.json").stdout.strip() == "600"

        try:
            ip = wait_for(_dhcp_lease, timeout=60, interval=2, what="lease from Kea")
        except AssertionError:
            print(sh("journalctl", "-u", "kea-dhcp4-server", "-n", "50", "--no-pager", check=False).stdout)
            print(sh("journalctl", "-u", "madmind", "-n", "50", "--no-pager", check=False).stdout)
            raise
        assert 100 <= int(ip.rsplit(".", 1)[1]) <= 150, ip
        status, leases = request("GET", f"{base}/subnets/{sid}/leases", token=token)
        assert status == 200 and any(lease["ip_address"] == ip and lease["mac_address"] == DHCP_MAC
                                     for lease in leases), leases

        # a reservation: Kea reloaded, the client gets it
        status, host = request("POST", f"{base}/subnets/{sid}/hosts",
                               {"hostname": "e2e-client", "mac_address": DHCP_MAC, "ip_address": "10.77.50.20"},
                               token=token, timeout=120)
        assert status == 201, host
        assert "10.77.50.20" in sh("cat", KEA_CONF).stdout
        wait_for(lambda: _dhcp_lease() == "10.77.50.20", timeout=40, interval=2, what="reserved address")

        # an option Kea reads as addresses, given a name: refused by the API
        status, out = request("POST", f"{base}/options", {"subnet_id": sid, "option_name": "ntp-servers",
                                                         "option_value": "pool.ntp.org"}, token=token)
        assert status == 422, out
        status, opt = request("POST", f"{base}/options", {"subnet_id": sid, "option_name": "ntp-servers",
                                                         "option_value": DHCP_HOST}, token=token, timeout=120)
        assert status == 201, opt
        assert '"ntp-servers"' in sh("cat", KEA_CONF).stdout
        status, st = request("GET", f"{base}/status", token=token)
        assert status == 200 and st["running"] and st["config_valid"] is True and st["total_leases"] >= 1, st

        # madmind starts Kea again when it starts (boot)
        sh("systemctl", "stop", "kea-dhcp4-server")
        sh("systemctl", "restart", "madmind")
        wait_for(lambda: _unit_active("kea-dhcp4-server"), timeout=60, what="Kea started again by madmind")
        wait_healthy()
        wait_for(lambda: _dhcp_lease() == "10.77.50.20", timeout=40, interval=2, what="served after restart")

        status, out = request("POST", f"{base}/stop", token=token, timeout=180)
        assert status == 200, out
        assert not _unit_active("kea-dhcp4-server")
        status, st = request("GET", f"{base}/status", token=token)
        assert status == 200 and st["running"] is False and st["enabled"] is False, st
    finally:
        request("DELETE", f"{base}/subnets/{sid}", token=token, timeout=120)
    assert "e2edhcp" not in sh("cat", KEA_CONF).stdout


# -- Reverse proxy through madmind (2.25.0) ---------------------------------

PROXY_ETC = "/etc/nginx-revproxy"
UPSTREAM_DIR = "/srv/e2e-upstream"


def _proxied(host, auth=None):
    """(HTTP status, body) of a request to the reverse proxy for `host`."""
    cmd = ["curl", "-s", "-m", "10", "-w", "\n%{http_code}", "-H", f"Host: {host}"]
    if auth:
        cmd += ["-u", auth]
    out = sh(*cmd, "http://127.0.0.1/", check=False).stdout
    body, _, code = out.rpartition("\n")
    return int(code or 0), body


@pytest.fixture
def upstream():
    """An HTTP server on 127.0.0.1:18081 the proxy forwards to."""
    sh("mkdir", "-p", UPSTREAM_DIR)
    sh("sh", "-c", f"echo e2e-upstream-ok > {UPSTREAM_DIR}/index.html")
    sh("systemctl", "stop", "e2e-upstream", check=False)
    sh("systemd-run", "--unit=e2e-upstream", "--collect", "python3", "-m", "http.server", "18081",
       "--bind", "127.0.0.1", "--directory", UPSTREAM_DIR)
    wait_for(lambda: "e2e-upstream-ok" in sh("curl", "-s", "-m", "2", "http://127.0.0.1:18081/", check=False).stdout,
             timeout=20, what="upstream up")
    yield
    sh("systemctl", "stop", "e2e-upstream", check=False)


def test_reverseproxy_through_madmind(token, upstream):
    """nginx-revproxy serves the files madmind writes: a host behind an access
    list asks for credentials and proxies with them; a change nginx -t refuses
    (unknown directive, upstream name that does not resolve: the check runs
    in a transient unit with the network) is refused before it is committed;
    madmind starts the instance again when it starts (boot); a deleted host
    and access list leave no file."""
    base = "/api/modules/reverseproxy"
    status, st = request("GET", f"{base}/service/status", token=token)
    assert status == 200 and not st["blocked"], st
    status, acl = request("POST", f"{base}/access_lists",
                          {"name": "e2e", "auths": [{"username": "e2e", "password": "E2e-Pass!1"}]},
                          token=token, timeout=120)
    assert status == 200, acl
    status, host = request("POST", f"{base}/hosts", {
        "name": "e2e", "domains": ["app.e2e.lab"], "forward_host": "127.0.0.1", "forward_port": 18081,
        "access_list_id": acl["id"]}, token=token, timeout=180)
    hid = host.get("id") if status == 200 else None
    try:
        assert hid, host
        site = f"{PROXY_ETC}/sites/madmin-proxy-{host['id']}.conf"
        try:
            wait_for(lambda: _proxied("app.e2e.lab")[0] == 401, timeout=30, what="credentials asked")
        except AssertionError:
            print(sh("journalctl", "-u", "nginx-revproxy", "-n", "50", "--no-pager", check=False).stdout)
            print(sh("journalctl", "-u", "madmind", "-n", "50", "--no-pager", check=False).stdout)
            raise
        code, body = _proxied("app.e2e.lab", "e2e:E2e-Pass!1")
        assert code == 200 and "e2e-upstream-ok" in body, (code, body)
        assert _proxied("app.e2e.lab", "e2e:wrong")[0] == 401

        for path in (f"{PROXY_ETC}/nginx.conf", site, f"{PROXY_ETC}/snippets/acl-{acl['id']}.conf"):
            assert "Written by madmind" in sh("cat", path).stdout, path
            assert sh("stat", "-c", "%a", path).stdout.strip() == "644", path
        assert sh("stat", "-c", "%a %G", f"{PROXY_ETC}/htpasswd").stdout.strip() == "750 www-data"
        assert sh("cat", f"{PROXY_ETC}/htpasswd/{acl['id']}").stdout.startswith("e2e:$2")
        assert sh("stat", "-c", "%a", "/var/lib/madmind/revproxy.json").stdout.strip() == "600"
        assert not [n for n in sh("ls", "-A", PROXY_ETC).stdout.split() if n.startswith(".check")]

        # refused by nginx -t before the commit: the host stays as it was
        before = sh("cat", site).stdout
        status, out = request("PATCH", f"{base}/hosts/{host['id']}",
                              {"custom_nginx_config": "gzip maybe;"}, token=token, timeout=180)
        assert status == 400 and 'invalid value "maybe"' in out["detail"], out
        assert site in out["detail"] and ".check" not in out["detail"], out
        # not in the allowlist (2.41.0): refused before nginx sees it
        status, out = request("PATCH", f"{base}/hosts/{host['id']}",
                              {"custom_nginx_config": "access_log /root/.bashrc;"}, token=token, timeout=180)
        assert status == 400 and "access_log" in out["detail"], out
        status, out = request("PATCH", f"{base}/hosts/{host['id']}",
                              {"forward_host": "e2e-missing.invalid"}, token=token, timeout=180)
        assert status == 400 and "host not found" in out["detail"], out
        status, h = request("GET", f"{base}/hosts/{host['id']}", token=token)
        assert status == 200 and h["forward_host"] == "127.0.0.1" and h["custom_nginx_config"] == "", h
        assert sh("cat", site).stdout == before

        # a change nginx takes: reloaded
        status, h = request("PATCH", f"{base}/hosts/{host['id']}",
                            {"custom_nginx_config": "add_header X-E2e madmind;"}, token=token, timeout=180)
        assert status == 200, h
        assert "add_header X-E2e madmind;" in sh("cat", site).stdout
        # a reload: the old workers finish their connections first
        wait_for(lambda: "X-E2e: madmind" in sh("curl", "-s", "-m", "10", "-D", "-", "-o", "/dev/null", "-u",
                                                "e2e:E2e-Pass!1", "-H", "Host: app.e2e.lab", "http://127.0.0.1/",
                                                check=False).stdout,
                 timeout=20, what="header of the custom configuration")

        # madmind starts the instance again when it starts (boot)
        sh("systemctl", "stop", "nginx-revproxy")
        sh("systemctl", "restart", "madmind")
        wait_for(lambda: _unit_active("nginx-revproxy"), timeout=60, what="nginx-revproxy started again by madmind")
        wait_healthy()
        wait_for(lambda: _proxied("app.e2e.lab", "e2e:E2e-Pass!1")[0] == 200, timeout=30, what="served after restart")
        status, st = request("GET", f"{base}/service/status", token=token)
        assert status == 200 and st["active"] is True, st
    finally:
        if hid:
            request("DELETE", f"{base}/hosts/{hid}", token=token, timeout=180)
        request("DELETE", f"{base}/access_lists/{acl['id']}", token=token, timeout=180)
    assert not [n for n in sh("ls", f"{PROXY_ETC}/sites").stdout.split() if n.startswith("madmin-proxy-")]
    assert sh("test", "-e", f"{PROXY_ETC}/htpasswd/{acl['id']}", check=False).returncode != 0
    assert _proxied("app.e2e.lab")[0] == 404


def test_restart_keeps_firewall():
    before = input_rules()
    restart_madmin()
    time.sleep(2)
    assert input_rules() == before
