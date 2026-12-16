"""The panel's nginx, root's crontab and packet captures through madmind (2.34.0)."""
import json
import ssl
import socket
import subprocess
import threading
import time
import urllib.request

import pytest

import madmin_client
from madmin_client import BASE, login, request, sh, wait_for, wait_healthy

SCRIPTS = "/opt/madmin/cron-scripts"
CERT = "/etc/madmin/ssl/server.crt"


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def test_docs_csp_is_path_scoped():
    context = ssl._create_unverified_context()
    with urllib.request.urlopen(f"{BASE}/api/docs", context=context) as response:
        docs_csp = response.headers["Content-Security-Policy"]
    with urllib.request.urlopen(f"{BASE}/", context=context) as response:
        app_csp = response.headers["Content-Security-Policy"]

    assert "https://cdn.jsdelivr.net" in docs_csp
    assert "'unsafe-inline'" in docs_csp
    assert "https://cdn.jsdelivr.net" not in app_csp
    assert "script-src 'self';" in app_csp


def _served(port):
    """SHA-256 of the certificate on a local port, None when nobody answers."""
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s, ctx.wrap_socket(s) as t:
            import hashlib
            return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()
    except OSError:
        return None


def test_port_and_back(token, monkeypatch):
    status, out = request("GET", "/api/settings/network", token=token)
    assert status == 200 and out["management_port"] == 7443 and out["ssl_enabled"], out
    try:
        status, out = request("POST", "/api/settings/network/port", {"port": 8444}, token=token)
        assert status == 200, out
        wait_for(lambda: _served(8444), timeout=15, what="panel on the new port")
        monkeypatch.setattr(madmin_client, "BASE", "https://localhost:8444")
        assert request("GET", "/api/settings/network", token=token)[1]["management_port"] == 8444
        # PostgreSQL's port: refused, the panel stays where it is
        assert request("POST", "/api/settings/network/port", {"port": 5432}, token=token)[0] == 400
    finally:
        monkeypatch.setattr(madmin_client, "BASE", "https://localhost:8444" if _served(8444) else BASE)
        status, out = request("POST", "/api/settings/network/port", {"port": 7443}, token=token)
    assert status == 200, out
    monkeypatch.setattr(madmin_client, "BASE", BASE)
    wait_for(lambda: _served(7443), timeout=15, what="panel back")
    assert sh("grep", "-c", "listen 7443 ssl;", "/etc/nginx/sites-available/madmin.conf").stdout.strip() == "1"


def _upload(token, crt, key):
    out = subprocess.run(
        ["curl", "-sk", "-w", "\n%{http_code}", "-H", f"Authorization: Bearer {token}", "-F", f"cert_file=@{crt}",
         "-F", f"key_file=@{key}", f"{BASE}/api/settings/network/ssl/upload"],
        capture_output=True, text=True, check=True).stdout
    body, _, status = out.rpartition("\n")
    return int(status), json.loads(body)


def test_certificate(token, tmp_path):
    """EC and RSA pairs are served at once; a key of another certificate is
    refused; the key is readable by root only."""
    def pair(name, *alg):
        crt, key = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "30", *alg, "-keyout", str(key), "-out",
                        str(crt), "-subj", f"/CN={name}.e2e"], check=True, capture_output=True)
        return crt, key
    ec = pair("ec", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")
    rsa = pair("rsa", "-newkey", "rsa:2048")
    before = _served(7443)
    status, out = _upload(token, ec[0], rsa[1])
    assert status == 400 and _served(7443) == before, out
    for name, (crt, key) in (("ec", ec), ("rsa", rsa)):
        status, out = _upload(token, crt, key)
        assert status == 200 and f"CN={name}.e2e" in out["subject"], out
        wanted = subprocess.run(f"openssl x509 -in {crt} -outform DER | sha256sum | cut -c1-64", shell=True,
                                capture_output=True, text=True, check=True).stdout.strip()
        wait_for(lambda: _served(7443) == wanted, timeout=15, what=f"{name} certificate served")
    assert sh("stat", "-c", "%a %U", "/etc/madmin/ssl/server.key").stdout.strip() == "600 root"
    status, out = request("POST", "/api/settings/network/ssl/renew", token=token)
    assert status == 200 and out["is_self_signed"] and "madmin.local" in out["subject"], out
    wait_healthy(timeout=30)


def test_certificate_of_an_older_install(token):
    """Before 2.34.0 it was under the data directory: moved at the next start."""
    conf, old = "/etc/nginx/sites-available/madmin.conf", "/opt/madmin/data/ssl"
    try:
        sh("sh", "-c", f"mkdir -p {old} && mv /etc/madmin/ssl/* {old}/ && sed -i 's#/etc/madmin/ssl/#{old}/#' {conf} "
                       "&& nginx -t && systemctl reload nginx")
        sh("systemctl", "restart", "madmin")
        wait_for(lambda: sh("test", "-s", CERT, check=False).returncode == 0
                 and sh("grep", "-c", "ssl_certificate.* /etc/madmin/ssl/", conf, check=False).stdout.strip() == "2",
                 timeout=60, what="certificate moved")
    finally:
        wait_healthy()
        sh("rm", "-rf", old)
    sh("nginx", "-t")


def test_public_downloads(token):
    path = "/api/settings/smtp"
    old = request("GET", path, token=token)[1].get("public_download_url") or ""
    try:
        status, out = request("PATCH", path, {"public_download_url": "https://vpn.e2e.test:9444"}, token=token)
        assert status == 200, out
        wait_for(lambda: _served(9444), timeout=15, what="public downloads")
        for p, code in (("/", "403"), ("/api/health", "403"), ("/api/modules/wireguard/download/x", None)):
            got = sh("curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", f"https://localhost:9444{p}").stdout
            assert got == code if code else got != "403", (p, got)
    finally:
        status, out = request("PATCH", path, {"public_download_url": old}, token=token)
    assert status == 200, out
    wait_for(lambda: _served(9444) is None, timeout=15, what="public downloads removed")
    assert sh("test", "-e", "/etc/nginx/sites-enabled/madmin-public.conf", check=False).returncode != 0


def test_cron(token):
    """A job of the scripts directory; a script others can write is refused;
    what else root's crontab holds is kept."""
    def tab():
        return sh("crontab", "-u", "root", "-l", check=False).stdout
    saved = tab()
    sh("sh", "-c", f"printf '#!/bin/sh\\n' > {SCRIPTS}/e2e.sh && chmod 755 {SCRIPTS}/e2e.sh && "
                   f"cp {SCRIPTS}/e2e.sh {SCRIPTS}/e2e-open.sh && chmod 777 {SCRIPTS}/e2e-open.sh && "
                   "printf 'E2E=1\\n# a note\\n' | crontab -u root -")
    try:
        new = {"schedule": "*/5 * * * *", "script": "e2e.sh", "args": ["it's"]}
        status, out = request("POST", "/api/cron/entries", new, token=token)
        assert status == 200, out
        status, out = request("POST", "/api/cron/entries", {**new, "script": "e2e-open.sh"}, token=token)
        assert status == 400 and "root only" in out["detail"], out
        job = f"*/5 * * * * {SCRIPTS}/e2e.sh 'it'\"'\"'s'"
        assert tab().splitlines() == ["E2E=1", "# a note", job]
        entries = request("GET", "/api/cron/entries", token=token)[1]["entries"]
        assert entries[2]["enabled"] is True and entries[2]["schedule"] == "*/5 * * * *", entries
        assert request("PATCH", "/api/cron/entries/2/toggle", token=token)[0] == 200
        assert tab().splitlines()[2] == f"# {job}"
        assert request("DELETE", "/api/cron/entries/2", token=token)[0] == 200
        assert tab().splitlines() == ["E2E=1", "# a note"]
    finally:
        sh("rm", "-f", f"{SCRIPTS}/e2e.sh", f"{SCRIPTS}/e2e-open.sh")
        if saved:
            subprocess.run(["sudo", "-n", "crontab", "-u", "root", "-"], input=saved, text=True, check=True)
        else:
            sh("crontab", "-u", "root", "-r", check=False)


def _capture(token, spec, stop_after=None):
    """The events of a capture, with UDP packets to a closed local port meanwhile."""
    done = threading.Event()

    def send():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            while not done.wait(0.1):
                try:
                    s.sendto(b"e2e", ("127.0.0.1", 45454))
                except OSError:
                    pass
    threading.Thread(target=send, daemon=True).start()
    req = urllib.request.Request(BASE + "/api/firewall/capture/stream", data=json.dumps(spec).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    evs = []
    try:
        with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=60) as r:
            for line in r:
                evs.append(json.loads(line))
                if stop_after and evs[-1]["t"] == "pkt":
                    stop_after(evs[0]["id"])
                    stop_after = None
    finally:
        done.set()
    return evs


def _units():
    return sh("systemctl", "list-units", "--no-legend", "madmin-capture-*").stdout.strip()


def test_capture(token, tmp_path):
    spec = {"interface": "lo", "protocol": "udp", "port": 45454, "max_packets": 5, "duration": 30}
    evs = _capture(token, spec)
    end = evs[-1]
    assert end["t"] == "end" and end["reason"] == "count" and end["packets"] == 5 and end["pcap"], evs
    lines = [l for e in evs if e["t"] == "pkt" for l in e["lines"]]
    assert len(lines) == 5 and all("127.0.0.1.45454" in l for l in lines), lines
    pcap = tmp_path / "e2e.pcap"
    subprocess.run(["curl", "-skf", "-H", f"Authorization: Bearer {token}", "-o", str(pcap),
                    f"{BASE}/api/firewall/capture/{evs[0]['id']}/pcap"], check=True)
    # 24 bytes of header, 5 records of 16 + 14 (Ethernet) + 28 (IP, UDP) + 3
    assert pcap.stat().st_size == 24 + 5 * 61

    # duration, and stop from the panel: the pcap is there both times
    evs = _capture(token, {**spec, "max_packets": 1000, "duration": 2})
    assert evs[-1]["reason"] == "duration" and evs[-1]["pcap"], evs
    evs = _capture(token, {**spec, "max_packets": 1000},
                   stop_after=lambda i: request("DELETE", f"/api/firewall/capture/{i}", token=token))
    assert evs[-1]["reason"] == "stopped" and evs[-1]["pcap"], evs
    wait_for(lambda: not _units(), timeout=15, what="capture units gone")

    status, out = request("POST", "/api/firewall/capture/validate", {"interface": "any", "bpf": "tcp and and"},
                          token=token)
    assert status == 400 and "tcpdump" in out["detail"], out


def test_capture_left_by_the_browser(token):
    proc = subprocess.Popen(
        ["curl", "-skN", "-H", f"Authorization: Bearer {token}", "-H", "Content-Type: application/json", "-d",
         json.dumps({"interface": "any", "duration": 300}), f"{BASE}/api/firewall/capture/stream"],
        stdout=subprocess.DEVNULL)
    try:
        wait_for(_units, timeout=15, what="capture running")
    finally:
        proc.kill()
        proc.wait()
    start = time.monotonic()
    wait_for(lambda: not _units(), timeout=40, what="capture stopped")
    assert time.monotonic() - start < 40
