"""2.31.0: a module's deactivation and activation on the system are madmind's
(module_task, in a transient unit). Runs last: the modules are deactivated,
checked, and activated again for the frontend tests that follow."""
import pytest

from madmin_client import login, request, restart_madmin, sh, wait_for, wait_healthy

MODULES = ["wireguard", "openvpn", "strongswan", "dns", "dhcp", "reverseproxy"]
PROXY_FILES = ["/etc/nginx-revproxy/nginx.conf", "/etc/systemd/system/nginx-revproxy.service",
               "/etc/logrotate.d/nginx-revproxy", "/etc/letsencrypt/renewal-hooks/deploy/madmin-revproxy-reload.sh"]


def exists(path):
    return sh("test", "-e", path, check=False).returncode == 0


def state(verb, unit):
    return sh("systemctl", verb, unit, check=False).stdout.strip()


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    return login()


def test_deactivation_removes_the_service(token):
    # What is not MADMIN's goes too: the module owns the service
    sh("mkdir", "-p", "/etc/wireguard", "/etc/swanctl/conf.d")
    for f in ("/etc/wireguard/e2eold.conf", "/etc/openvpn/e2eold.conf", "/etc/swanctl/conf.d/madmin_e2eold.conf",
              "/etc/sysctl.d/99-wireguard.conf", "/etc/sysctl.d/99-openvpn.conf", "/etc/sysctl.d/99-strongswan.conf"):
        sh("sh", "-c", f"echo '# e2e' > {f}")
    sh("ip", "link", "add", "e2ehand", "type", "wireguard")
    sh("systemctl", "enable", "named", "openvpn-server@e2eold")

    for m in MODULES:
        status, out = request("POST", f"/api/modules/{m}/deactivate", token=token, timeout=600)
        assert status == 200 and out["success"], f"{m}: {out}"
        assert "on_disable" not in str(out), f"{m}: {out}"

    for gone in ("/etc/wireguard/e2eold.conf", "/etc/openvpn/e2eold.conf", "/etc/swanctl/conf.d/madmin_e2eold.conf",
                 "/etc/sysctl.d/99-wireguard.conf", "/etc/sysctl.d/99-openvpn.conf",
                 "/etc/sysctl.d/99-strongswan.conf", "/sys/class/net/e2ehand", "/etc/nginx-revproxy", *PROXY_FILES):
        assert not exists(gone), gone
    for d in ("/etc/openvpn/server", "/etc/openvpn/client", "/etc/wireguard"):
        assert exists(d) and not sh("ls", "-A", d).stdout.strip(), d
    for unit in ("named", "kea-dhcp4-server", "strongswan", "nginx-revproxy"):
        assert state("is-active", unit) != "active", unit
    for unit in ("named", "kea-dhcp4-server", "openvpn-server@e2eold"):
        assert state("is-enabled", unit) != "enabled", unit
    # what MADMIN itself needs stays
    assert sh("sysctl", "-n", "net.ipv4.ip_forward").stdout.strip() == "1"
    assert exists("/etc/sysctl.d/99-madmin.conf")


def test_activation_sets_the_service_up(token):
    restart_madmin()
    for m in MODULES:
        status, out = request("POST", f"/api/modules/{m}/activate", token=token, timeout=900)
        assert status == 200, f"{m}: {out}"
    assert state("is-active", "strongswan") == "active" and state("is-enabled", "strongswan") == "enabled"
    assert "ike_name = yes" in sh("cat", "/etc/strongswan.d/charon-systemd.conf").stdout
    for unit in ("named", "kea-dhcp4-server"):
        assert state("is-active", unit) != "active" and state("is-enabled", unit) != "enabled", unit
    assert exists("/var/log/openvpn")
    restart_madmin()
    token = login()
    status, _ = request("GET", "/api/modules/wireguard/instances", token=token)
    assert status == 200
    for f in PROXY_FILES:
        assert exists(f), f
    assert state("is-enabled", "nginx-revproxy") == "enabled"
    wait_for(lambda: state("is-active", "nginx-revproxy") == "active", timeout=30, what="reverse proxy up")
    status, st = request("GET", "/api/modules/reverseproxy/service/status", token=token)
    assert status == 200 and not st["blocked"], st
