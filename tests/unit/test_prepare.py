"""scripts/madmin-prepare: the backend's directories and nginx's way to it."""
import importlib.util
import os
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "madmin-prepare"


@pytest.fixture
def prepare(tmp_path, monkeypatch):
    loader = SourceFileLoader("madmin_prepare", str(SCRIPT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("madmin_prepare", loader))
    loader.exec_module(module)
    nginx = tmp_path / "nginx"
    for d in ("conf.d", "snippets", "sites-available"):
        (nginx / d).mkdir(parents=True)
    monkeypatch.setattr(module, "UPSTREAM", str(nginx / "conf.d/madmin-backend.conf"))
    monkeypatch.setattr(module, "PROXIES", (str(nginx / "snippets/madmin-proxy.conf"),
                                            str(nginx / "sites-available/madmin-public.conf")))
    module.commands = []
    monkeypatch.setattr(module, "run", lambda *cmd: module.commands.append(cmd))
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    return module


def test_nginx_moved_to_the_socket(prepare):
    snippet = Path(prepare.PROXIES[0])
    snippet.write_text("proxy_pass http://127.0.0.1:8000;\nproxy_http_version 1.1;\n")
    assert prepare.nginx() is True
    assert snippet.read_text() == "proxy_pass http://madmin_backend;\nproxy_http_version 1.1;\n"
    assert "server unix:/run/madmin/uvicorn.sock" in Path(prepare.UPSTREAM).read_text()
    assert not Path(prepare.PROXIES[1]).exists()
    assert prepare.commands == [("nginx", "-t", "-q"), ("systemctl", "reload", "nginx.service")]
    # Nothing to do at the next start
    assert prepare.nginx() is False and len(prepare.commands) == 2


def test_nginx_refusal_puts_the_files_back(prepare, monkeypatch):
    snippet = Path(prepare.PROXIES[0])
    snippet.write_text("proxy_pass http://127.0.0.1:8000;\n")

    def refuse(*cmd):
        raise prepare.PrepareError("bad")
    monkeypatch.setattr(prepare, "run", refuse)
    with pytest.raises(prepare.PrepareError):
        prepare.nginx()
    assert snippet.read_text() == "proxy_pass http://127.0.0.1:8000;\n"
    assert not Path(prepare.UPSTREAM).exists()


def test_a_persons_account_is_refused(prepare, monkeypatch):
    monkeypatch.setattr(prepare.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=1000))
    with pytest.raises(prepare.PrepareError, match="not a system account"):
        prepare.user()


def test_owner_changed_without_following_links(prepare, tmp_path, monkeypatch):
    top, outside = tmp_path / "data", tmp_path / "outside"
    (top / "sub").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret").write_text("x")
    (top / "sub/file").write_text("x")
    (top / "sub/link").symlink_to(outside / "secret")
    (top / "dirlink").symlink_to(outside)
    os.link(outside / "secret", top / "hard")
    done = []
    monkeypatch.setattr(prepare.os, "fchown", lambda fd, u, g: done.append(os.readlink(f"/proc/self/fd/{fd}")))
    monkeypatch.setattr(prepare.os, "chown", lambda name, u, g, dir_fd, follow_symlinks: done.append((name, follow_symlinks)))
    prepare.own(str(top), 0o750, os.getuid() + 1, os.getgid() + 1)
    assert sorted(d for d in done if isinstance(d, str)) == sorted(map(str, (top, top / "sub")))
    assert sorted(d for d in done if isinstance(d, tuple)) == [("dirlink", False), ("file", False), ("link", False)]
    assert top.stat().st_mode & 0o7777 == 0o750
    done.clear()
    prepare.own(str(top), 0o750, os.getuid(), os.getgid())
    assert done == []


def test_arp_settings_once(prepare, tmp_path, monkeypatch):
    path = tmp_path / "98-madmin-arp.conf"
    monkeypatch.setattr(prepare, "SYSCTL", str(path))
    prepare.arp()
    assert "all.arp_ignore = 1" in path.read_text() and "all.arp_announce = 2" in path.read_text()
    prepare.arp()
    assert prepare.commands == [("sysctl", "-q", "-p", str(path))]

    # a kernel that refuses them does not keep MADMIN down
    def refuse(*cmd):
        raise prepare.PrepareError("bad")
    monkeypatch.setattr(prepare, "run", refuse)
    path.unlink()
    prepare.arp()
    assert path.exists()
