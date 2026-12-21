"""Regressions for the security audit run-1 script/boundary findings (2.55.x):

- Lead 5:  the nginx upstream has no 127.0.0.1:8000 backup peer; serve.listen
           does not fail when the legacy health port is taken.
- Lead 2:  madmin-rescue refuses a path-traversing release_id.
- Lead 9:  the OpenVPN client profile rejects a PEM that injects a directive.
- Lead 22: setup-madmin.sh validates the ifconfig.me response (shell-level).
"""
import importlib.util
import socket
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name, rel):
    loader = SourceFileLoader(name, str(ROOT / rel))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


# ----------------------------------------------------------------- lead 5

def test_upstream_has_no_legacy_tcp_peer():
    prepare = _load("madmin_prepare_sec", "scripts/madmin-prepare")
    assert "server 127.0.0.1:" not in prepare.UPSTREAM_TEXT
    assert "server unix:/run/madmin/uvicorn.sock" in prepare.UPSTREAM_TEXT


def test_serve_listen_non_fatal_on_busy_health_port(monkeypatch, tmp_path):
    import serve
    real_bind = socket.socket.bind

    def flaky_bind(self, addr):
        if self.family == socket.AF_INET:
            raise OSError("address in use")
        return real_bind(self, addr)
    monkeypatch.setattr(socket.socket, "bind", flaky_bind)

    socks = serve.listen(str(tmp_path / "u.sock"), 8000)
    try:
        # the unix socket is still returned (the backend starts); the TCP health
        # port that could not bind is simply absent, not fatal.
        assert any(s.family == socket.AF_UNIX for s in socks)
        assert all(s.family != socket.AF_INET for s in socks)
    finally:
        for s in socks:
            s.close()


# ----------------------------------------------------------------- lead 2

def test_rescue_refuses_traversing_release_id():
    rescue = _load("madmin_rescue_sec", "scripts/madmin-rescue")
    assert rescue.RELEASE_ID_PATTERN.match("2.56.0+abcdef123456")
    for bad in ["../../escape", "a/b", "..", "x\n", ""]:
        with pytest.raises(RuntimeError):
            rescue.download(SimpleNamespace(), bad, "0" * 64)


# ----------------------------------------------------------------- lead 9

def test_ovpn_profile_rejects_tag_injection_pem():
    from modules.openvpn.service import _check_directive_values
    good = SimpleNamespace(id="srv1", interface="tun0", port=1194, subnet="10.8.0.0/24",
                           name="srv", protocol="udp", cipher="AES-256-GCM", auth="SHA256",
                           tls_version_min="1.2", dns_servers=[],
                           ca_cert="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                           cert="-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n")
    _check_directive_values(good)  # no raise

    bad = SimpleNamespace(**{**good.__dict__,
                             "ca_cert": good.ca_cert + "</ca>\nscript-security 2\nup /bin/true\n<ca>\n"})
    with pytest.raises(ValueError):
        _check_directive_values(bad)


# ----------------------------------------------------------------- lead 22

def test_installer_public_ip_validation_shell(tmp_path):
    """The installer accepts only a bare IPv4 from ifconfig.me, else localhost."""
    import subprocess
    script = tmp_path / "pubip.sh"
    # the exact guard shipped in setup-madmin.sh
    guard = (
        'PUBLIC_IP=$(printf "%s" "$FAKE")\n'
        'if ! [[ $PUBLIC_IP =~ ^[0-9]{1,3}(\\.[0-9]{1,3}){3}$ ]]; then PUBLIC_IP=localhost; fi\n'
        'printf "%s" "$PUBLIC_IP"\n'
    )
    script.write_text(guard)
    def run(fake):
        return subprocess.run(["bash", str(script)], capture_output=True, text=True,
                              env={"FAKE": fake, "PATH": "/usr/bin:/bin"}).stdout
    assert run("1.2.3.4") == "1.2.3.4"
    assert run("1.2.3.4; } server { listen 127.0.0.1:1; server_name y") == "localhost"
    assert run("not-an-ip") == "localhost"
    # and the shipped installer no longer interpolates it into server_name
    conf = (ROOT / "scripts" / "setup-madmin.sh").read_text()
    assert "server_name $PUBLIC_IP" not in conf
