"""The machine through madmind (2.36.0): what the manager agent asks for. No
manager here: the calls go straight to madmind's socket, as root."""
import json
import subprocess
import time

import pytest

from madmin_client import sh, wait_for, wait_healthy

CMD = "0f8fad5b-d9cb-469f-a165-70867728950e"
CLIENT = """
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(900)
s.connect("/run/madmind/madmind.sock")
f = s.makefile("rw")
def call(n, method, params):
    f.write(json.dumps({"id": n, "method": method, "params": params}) + "\\n")
    f.flush()
    return json.loads(f.readline())
call(1, "hello", {"client": "e2e", "protocol": 1})
print(json.dumps(call(2, sys.argv[1], json.loads(sys.argv[2]))))
"""


@pytest.fixture(scope="module", autouse=True)
def ready():
    wait_healthy()


def call(method, **params):
    return json.loads(sh("python3", "-c", CLIENT, method, json.dumps(params)).stdout)


def task(action, **values):
    reply = call("host_task", action=action, **values)
    assert reply.get("error") is None, reply
    return reply["result"]


def test_queries():
    out = call("host_query", what="sshd")["result"]
    assert out["installed"] and out["success"] and "port " in out["output"], out
    assert call("host_query", what="upgrades")["result"]["success"]
    out = call("host_query", what="needrestart")["result"]
    assert not out["installed"] or "NEEDRESTART-" in out["output"], out
    assert call("host_state", job=None)["result"]["job"] is None
    assert call("host_task", action="run", command="id")["error"]["code"] == "bad_request"


def test_support_ssh(tmp_path):
    """The manager's CA trusted by sshd, a certificate accepted only while the
    grant is open, everything as before afterwards."""
    ca, key = str(tmp_path / "ca"), str(tmp_path / "key")
    for k in (ca, key):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k], check=True)
    subprocess.run(["ssh-keygen", "-q", "-s", ca, "-I", "e2e", "-n", "madmin-support-e2e", "-V", "+10m",
                    key + ".pub"], check=True)
    port = next(l.split()[1] for l in call("host_query", what="sshd")["result"]["output"].splitlines()
                if l.startswith("port "))

    def login():
        return subprocess.run(
            ["ssh", "-i", key, "-p", port, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o",
             "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "root@127.0.0.1", "echo", "in"],
            capture_output=True, text=True).stdout.strip() == "in"
    sh("mkdir", "-p", "/run/sshd")

    def arm():
        # Setting the SSH trust anchor needs a one-time, root-owned
        # authorization (audit lead 1); the root manager CLI drops it, here the
        # test does (it runs as root). madmind consumes it on the next call.
        sh("sh", "-c", "mkdir -p /opt/madmin/state && printf ok > /opt/madmin/state/ssh_authz "
                       "&& chmod 600 /opt/madmin/state/ssh_authz")

    try:
        assert not login()
        pub = " ".join(open(ca + ".pub").read().split()[:2]) + " e2e ca"
        # ssh_trust without the authorization is refused (audit lead 1)
        assert call("host_task", action="ssh_trust", ca=pub).get("error") is not None
        arm()
        assert task("ssh_trust", ca=pub)["changed"]
        arm()
        assert not task("ssh_trust", ca=pub)["changed"]
        assert not login()
        task("ssh_grant", instance_id="e2e", expires_at=int(time.time()) + 600)
        assert "madmin-support-e2e" in sh("cat", "/etc/ssh/madmin_principals/root").stdout
        wait_for(login, timeout=20, what="support login")
        assert task("ssh_revoke")["changed"] and not login()
        task("ssh_grant", instance_id="e2e", expires_at=int(time.time()) - 60)
        assert not login()
        # sshd refuses the key: the CA stays the one before
        arm()
        bad = call("host_task", action="ssh_trust", ca="ssh-ed25519 AAAA")
        kept = sh("cat", "/etc/ssh/madmin_manager_ca.pub").stdout.strip()
        assert kept == pub or bad.get("error") is None, (bad, kept)
    finally:
        # without the authorization: it only takes trust away
        task("ssh_forget")
    for f in ("/etc/ssh/madmin_manager_ca.pub", "/etc/ssh/madmin_principals",
              "/etc/ssh/sshd_config.d/20-madmin-manager.conf"):
        assert sh("test", "-e", f, check=False).returncode != 0, f
    assert not login()


def test_os_tasks():
    task("refresh")
    # only what needrestart lists, never a name given from outside
    assert task("restart_services", command_id=CMD, services=["nginx-e2e.service"])["services"] == []
    drop = "/etc/systemd/system/apt-daily-upgrade.timer.d/50-madmin.conf"
    try:
        assert task("autoupdate", time="03:30", tz="Europe/Rome", randomize_minutes=15)["changed"]
        assert "03:30:00 Europe/Rome" in sh("systemctl", "show", "-p", "TimersCalendar", "apt-daily-upgrade.timer").stdout
    finally:
        sh("rm", "-f", drop)
        sh("systemctl", "daemon-reload")
        sh("systemctl", "restart", "apt-daily-upgrade.timer")


def test_update_refused():
    """A release MADMIN's downloads hold: not through a link, not with another
    hash, not without a good signature."""
    name = "9.9.9+e2e"
    path = f"/opt/madmin/data/downloads/{name}.release"

    def update(sha):
        reply = call("host_task", action="update", release_id=name, sha256=sha, command_id=CMD)
        assert reply["error"]["code"] == "failed", reply
        return reply["error"]["message"]
    sh("mkdir", "-p", "/opt/madmin/data/downloads")
    try:
        sh("ln", "-s", "/etc/shadow", path)
        assert "not a file" in update("0" * 64)
        sh("rm", path)
        sh("sh", "-c", f"echo not a release > {path}")
        assert "sha256" in update("0" * 64)
        sha = sh("sha256sum", path).stdout.split()[0]
        assert "refused" in update(sha)
    finally:
        sh("rm", "-f", path)
    assert not sh("ls", "-A", "/opt/madmin/state/downloads", check=False).stdout.strip()
