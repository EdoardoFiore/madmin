"""The reverse proxy's certificates and port check through madmind (2.35.0).
certbot is replaced by a script that makes the same lineage with openssl: no
certificate authority is asked."""
import re
import socket
import ssl
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from madmin_client import login, request, restart_madmin, sh, wait_for, wait_healthy

API = "/api/modules/reverseproxy"
CERTBOT = "/usr/bin/certbot"
LIVE = "/etc/letsencrypt/live"
FAKE = r"""#!/bin/sh
# e2e: what MADMIN runs of certbot, without a certificate authority
echo "$@" >> /var/log/letsencrypt/e2e-calls
verb=$1; name=; domain=
while [ $# -gt 0 ]; do
  case $1 in
    --cert-name) name=$2;;
    -d) [ -n "$domain" ] || domain=$2;;
  esac
  shift
done
case $verb in
  certonly)
    [ "$domain" != refused.e2e.lab ] || { echo "e2e: challenge failed" >&2; exit 1; }
    mkdir -p "/etc/letsencrypt/live/$name" && cd "/etc/letsencrypt/live/$name" &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 80 -subj "/CN=$domain" \
      -addext "subjectAltName=DNS:$domain" -keyout privkey.pem -out fullchain.pem &&
    mkdir -p /etc/letsencrypt/renewal && touch "/etc/letsencrypt/renewal/$name.conf";;
  delete) rm -r "/etc/letsencrypt/live/$name" "/etc/letsencrypt/renewal/$name.conf";;
esac
"""


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def foreign_listeners(ss):
    """Who listens in `ss -Hltnp`, apart from nginx (the panel's or the proxy's)."""
    return sorted(set(re.findall(r'\("([^"]+)",pid=', ss)) - {"nginx"})


@pytest.fixture
def port_443():
    """Some GitHub runners come with a process of their own on 443
    (outbound-proxy): the proxy cannot serve there. A release needs a run
    where these tests were not skipped."""
    others = foreign_listeners(sh("ss", "-Hltnp", "sport = :443").stdout)
    if others:
        pytest.skip(f"port 443 of this machine is taken by {', '.join(others)}")


@pytest.fixture
def certbot():
    sh("mv", CERTBOT, f"{CERTBOT}.e2e")
    try:
        subprocess.run(["sudo", "tee", CERTBOT], input=FAKE, text=True, check=True, stdout=subprocess.DEVNULL)
        sh("chmod", "755", CERTBOT)
        yield
    finally:
        sh("mv", f"{CERTBOT}.e2e", CERTBOT)


def _tls(name):
    """The certificate served for `name` on 443, None when nobody answers."""
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=3) as s, \
                ctx.wrap_socket(s, server_hostname=name) as t:
            return ssl.DER_cert_to_PEM_cert(t.getpeercert(binary_form=True)).strip()
    except OSError:
        return None


def _end(text):
    end = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return end if end.tzinfo else end.replace(tzinfo=timezone.utc)


def test_certificate(port_443, token, certbot):
    """Issued, served on 443, its end read again after a renewal MADMIN did
    not ask for, refused with certbot's words, revoked and deleted."""
    hosts = []
    try:
        for name in ("tls.e2e.lab", "refused.e2e.lab"):
            status, h = request("POST", f"{API}/hosts", {
                "name": name, "domains": [name], "forward_host": "127.0.0.1", "forward_port": 18081},
                token=token, timeout=180)
            assert status == 200, h
            hosts.append(h["id"])
        hid, refused = hosts
        status, out = request("POST", f"{API}/hosts/{refused}/certificate", {}, token=token, timeout=300)
        assert status == 500 and "e2e: challenge failed" in out["detail"], out

        status, cert = request("POST", f"{API}/hosts/{hid}/certificate", {}, token=token, timeout=300)
        assert status == 200, cert
        now = datetime.now(timezone.utc)
        assert timedelta(days=79) < _end(cert["expires_at"]) - now < timedelta(days=81), cert
        assert "-d tls.e2e.lab" in sh("cat", "/var/log/letsencrypt/e2e-calls").stdout
        crt = f"{LIVE}/madmin-{hid}/fullchain.pem"
        wait_for(lambda: _tls("tls.e2e.lab") == sh("cat", crt).stdout.strip(), timeout=30, what="certificate served")

        # certbot's timer renews it: the new end is read at the next start
        sh("openssl", "req", "-x509", "-key", f"{LIVE}/madmin-{hid}/privkey.pem", "-days", "90",
           "-subj", "/CN=tls.e2e.lab", "-out", crt)
        restart_madmin()
        token = login()

        def renewed():
            h = request("GET", f"{API}/hosts/{hid}", token=token)[1]
            return _end(h["certificate"]["expires_at"]) - now > timedelta(days=89)
        wait_for(renewed, timeout=30, what="the renewed certificate's end")

        status, out = request("DELETE", f"{API}/hosts/{hid}/certificate", token=token, timeout=300)
        assert status == 200 and out == {"ok": True, "warning": None}, out
        assert sh("test", "-e", f"{LIVE}/madmin-{hid}", check=False).returncode != 0
        assert request("GET", f"{API}/hosts/{hid}", token=token)[1]["certificate"] is None
        assert "ssl_certificate" not in sh("cat", f"/etc/nginx-revproxy/sites/madmin-proxy-{hid}.conf").stdout
    finally:
        for h in hosts:
            request("DELETE", f"{API}/hosts/{h}", token=token, timeout=180)


def test_preflight(port_443, token):
    """The instance's own processes are not a warning; a listen 80 of the
    panel's nginx is a conflict."""
    status, out = request("GET", f"{API}/preflight", token=token, timeout=60)
    assert status == 200 and out["ok"] and out["warnings"] == [], out
    conf = "/etc/nginx/conf.d/e2e-conflict.conf"
    sh("sh", "-c", f"echo 'server {{ listen 127.0.0.9:80; }}' > {conf}")
    try:
        status, out = request("GET", f"{API}/preflight", token=token, timeout=60)
    finally:
        sh("rm", "-f", conf)
    assert status == 200 and not out["ok"], out
    assert [c["type"] for c in out["conflicts"]] == ["nginx_listen"] and conf in out["conflicts"][0]["detail"], out
