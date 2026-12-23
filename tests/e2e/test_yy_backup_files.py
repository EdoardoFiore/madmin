"""2.37.0: the modules' certificates and keys in a configuration backup go
through madmind (module_files_*), private keys only sealed; an archive from
before holds copies of the files (easy-rsa folders included) and still
restores. A restore restarts MADMIN: these run next to last."""
import io
import json
import tarfile

import pytest

from madmin_client import confirm_pending, login, request, sh, upload, wait_for, wait_healthy
from test_reverseproxy import API as PROXY, LIVE, _tls, certbot, port_443  # noqa: F401  (fixtures)

SWANCTL = "/etc/swanctl"
OVPN = "/api/modules/openvpn/instances"


@pytest.fixture(scope="module", autouse=True)
def healthy():
    wait_healthy()


def put(path, text, mode="600"):
    sh("sh", "-c", f"mkdir -p \"$(dirname '{path}')\" && printf '%s' '{text}' > '{path}' && chmod {mode} '{path}'")


def exists(path):
    return sh("test", "-e", path, check=False).returncode == 0


def started():
    return sh("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "madmin").stdout.strip()


def export(token):
    status, out = request("POST", "/api/backup/export", token=token, timeout=180)
    assert status == 200, out
    path = sh("sh", "-c", f"find /opt/madmin -name '{out['filename']}' | head -1").stdout.strip()
    return out["filename"], path


def after_restore(before, result):
    """The restored instance, restarted: a fresh token."""
    assert result["success"], result
    wait_for(lambda: started() not in ("0", before), timeout=90, what="restart after the restore")
    wait_healthy()
    confirm_pending()
    return login()


def archive_text(path, member):
    return sh("sh", "-c", f"tar -xzOf '{path}' --wildcards '*/{member}'").stdout


def test_files_there_and_back(port_443, certbot):  # noqa: F811
    token = login()
    status, h = request("POST", f"{PROXY}/hosts", {
        "name": "bk.e2e.lab", "domains": ["bk.e2e.lab"], "forward_host": "127.0.0.1", "forward_port": 18081},
        token=token, timeout=180)
    assert status == 200, h
    hid = h["id"]
    restored = f"/etc/nginx-revproxy/certs/{hid}"
    put(f"{SWANCTL}/x509/e2e.pem", "e2e certificate", "644")
    put(f"{SWANCTL}/private/e2e.key", "e2e private key")
    path = None
    try:
        status, out = request("POST", f"{PROXY}/hosts/{hid}/certificate", {}, token=token, timeout=300)
        assert status == 200, out
        crt = sh("cat", f"{LIVE}/madmin-{hid}/fullchain.pem").stdout.strip()
        name, path = export(token)
        files = json.loads(archive_text(path, "modules/strongswan/files.json"))["files"]
        entry = {f["name"]: f for f in files}
        assert entry["private/e2e.key"]["sealed"].startswith("mms1.") and "content" not in entry["private/e2e.key"]
        assert "content" in entry["x509/e2e.pem"]
        proxy = archive_text(path, "modules/reverseproxy/files.json")
        assert f"certs/{hid}/privkey.pem" in proxy and ".module_file." in proxy

        # another machine: neither the files nor certbot's lineage
        sh("rm", "-r", f"{SWANCTL}/x509/e2e.pem", f"{SWANCTL}/private/e2e.key", f"{LIVE}/madmin-{hid}",
           f"/etc/letsencrypt/renewal/madmin-{hid}.conf")
        before = started()
        status, out = request("POST", f"/api/backup/restore/{name}", token=token, timeout=600)
        assert status == 200, out
        token = after_restore(before, out)
        assert sh("cat", f"{SWANCTL}/private/e2e.key").stdout == "e2e private key"
        assert sh("stat", "-c", "%a", f"{SWANCTL}/private/e2e.key").stdout.strip() == "600"
        assert sh("cat", f"{SWANCTL}/x509/e2e.pem").stdout == "e2e certificate"
        assert sh("cat", f"{restored}/fullchain.pem").stdout.strip() == crt
        assert sh("stat", "-c", "%a", f"{restored}/privkey.pem").stdout.strip() == "600"
        wait_for(lambda: _tls("bk.e2e.lab") == crt, timeout=30, what="the restored certificate served")

        # certbot gets its own: the restored one goes
        status, out = request("POST", f"{PROXY}/hosts/{hid}/certificate", {}, token=token, timeout=300)
        assert status == 200, out
        own = sh("cat", f"{LIVE}/madmin-{hid}/fullchain.pem").stdout.strip()
        assert own != crt and not exists(restored)
        wait_for(lambda: _tls("bk.e2e.lab") == own, timeout=30, what="certbot's certificate served")
    finally:
        request("DELETE", f"{PROXY}/hosts/{hid}", token=token, timeout=300)
        sh("rm", "-f", f"{SWANCTL}/x509/e2e.pem", f"{SWANCTL}/private/e2e.key", *([path] if path else []))


PKI = r"""
set -e
d=$1; id=$2; rm -rf "$d"; mkdir -p "$d/pki/issued" "$d/pki/private"; cd "$d/pki"
openssl req -x509 -newkey rsa:2048 -nodes -days 900 -subj "/CN=e2e old CA" -keyout private/ca.key -out ca.crt 2>/dev/null
for n in server_$id anna; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout private/$n.key -out $n.csr 2>/dev/null
  openssl x509 -req -in $n.csr -CA ca.crt -CAkey private/ca.key -CAcreateserial -days 800 -out issued/$n.crt 2>/dev/null
done
printf 'R\t360101000000Z\t261208101500Z\t0A1B\tunknown\t/CN=gone\n' > index.txt
openvpn --genkey tls-crypt-v2-server "$d/tls.key"
chmod -R a+rX "$d"
"""


def test_archive_from_before(tmp_path):
    """An archive as 1.5.x and 2.x up to 2.26 made it: files copied in clear,
    an OpenVPN server whose PKI is an easy-rsa folder."""
    token = login()
    status, inst = request("POST", OVPN, {"name": "e2eold", "port": 51196, "subnet": "10.191.0.0/24"},
                           token=token, timeout=600)
    assert status == 201, inst
    iid = inst["id"]
    sdir = f"/etc/openvpn/server/{iid}"
    path = None
    try:
        status, client = request("POST", f"{OVPN}/{iid}/clients", {"name": "anna"}, token=token, timeout=300)
        assert status in (200, 201), client
        _, path = export(token)
        pki = tmp_path / "pki"
        sh("bash", "-c", PKI, "pki", str(pki), iid)
        raw = io.BytesIO(sh_bytes("cat", path))
        old = io.BytesIO()
        with tarfile.open(fileobj=raw) as src, tarfile.open(fileobj=old, mode="w:gz") as dst:
            root = src.getnames()[0].split("/")[0]

            def add(name, data):
                info = tarfile.TarInfo(f"{root}/{name}")
                info.size = len(data)
                dst.addfile(info, io.BytesIO(data))
            for m in src.getmembers():
                data = src.extractfile(m).read() if m.isreg() else None
                if m.name.endswith("/files.json"):
                    continue
                if m.name.endswith("modules/openvpn/data.json"):
                    tables = json.loads(data)
                    for row in tables["ovpn_instance"]:
                        if row["id"] == iid:
                            for k in ("ca_cert", "ca_key", "server_cert", "server_key", "server_serial",
                                      "tls_server_key", "crl", "crl_next_update"):
                                row.pop(k)
                    for row in tables["ovpn_client"]:
                        if row["instance_id"] == iid:
                            for k in ("cert", "key", "cert_serial"):
                                row.pop(k)
                    data = json.dumps(tables).encode()
                    m.size = len(data)
                dst.addfile(m, io.BytesIO(data) if data is not None else None)
            base = f"modules/openvpn/files{sdir}"
            for f in sorted((pki / "pki").rglob("*")):
                if f.is_file():
                    add(f"{base}/easy-rsa/pki/{f.relative_to(pki / 'pki')}", sh_bytes("cat", str(f)))
            add(f"{base}/tls-crypt-v2.key", sh_bytes("cat", str(pki / "tls.key")))
            add("modules/strongswan/files/etc/swanctl/private/e2eold.key", b"old private key")
            add("modules/strongswan/files/etc/swanctl/conf.d/e2eold.conf", b"connections { }")

        before = started()
        status, out = upload("/api/backup/import", "file", "madmin-config-old.tar.gz", old.getvalue(),
                             token=token, timeout=600)
        assert status == 200, out
        token = after_restore(before, out)
        assert sh("cat", f"{SWANCTL}/private/e2eold.key").stdout == "old private key"
        assert not exists(f"{SWANCTL}/conf.d/e2eold.conf")
        # the old CA serves the instance, and its folder was never put on disk
        assert "e2e old CA" in sh("openssl", "x509", "-in", f"{sdir}/ca.crt", "-noout", "-subject").stdout
        assert not exists(f"{sdir}/easy-rsa")
        assert sh("openssl", "verify", "-CAfile", f"{sdir}/ca.crt", "-crl_check", "-CRLfile", f"{sdir}/crl.pem",
                  f"{sdir}/server.crt", check=False).returncode == 0
        assert "0A1B" in sh("openssl", "crl", "-in", f"{sdir}/crl.pem", "-noout", "-text").stdout

        # a folder left on disk by an earlier release goes at the next start
        put(f"{sdir}/easy-rsa/pki/private/ca.key", "x")
        before = started()
        sh("systemctl", "restart", "madmin")
        wait_healthy()
        wait_for(lambda: not exists(f"{sdir}/easy-rsa"), timeout=30, what="easy-rsa folder removed")
        assert exists(f"{sdir}/ca.crt")
    finally:
        token = login()
        assert request("DELETE", f"{OVPN}/{iid}", token=token, timeout=180)[0] == 204
        sh("rm", "-f", f"{SWANCTL}/private/e2eold.key", *([path] if path else []))
    assert not exists(sdir)


def sh_bytes(*cmd):
    import subprocess
    return subprocess.run(["sudo", "-n", *cmd], capture_output=True, check=True).stdout
