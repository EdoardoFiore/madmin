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


@pytest.fixture
def network(prepare, tmp_path, monkeypatch):
    """ens18 = WAN in netplan, ens19 and ens20 left to Ubuntu's file."""
    default = tmp_path / "zzzz-dracut-default.network"
    default.write_text("[Network]\nDHCP=yes\n")
    links = tmp_path / "links"
    links.mkdir()
    monkeypatch.setattr(prepare, "DEFAULT_NETWORK", str(default))
    monkeypatch.setattr(prepare, "LINKS", str(links))
    monkeypatch.setattr(prepare, "CARDS", str(tmp_path / "d" / "50-madmin.conf"))
    net = SimpleNamespace(routes=[{"dst": "default", "dev": "ens20", "metric": 1024}, {"dst": "default", "dev": "ens18"}],
                          given={"scope": "global", "local": "10.0.0.7", "dynamic": True}, path=Path(prepare.CARDS),
                          wan={"scope": "global", "local": "192.0.2.2"})

    def files(**by_card):
        for n, f in enumerate(by_card.values(), 2):
            (links / str(n)).write_text(f"ADMIN_STATE=configured\nNETWORK_FILE={f}\n")
    net.files = files
    files(ens18="/run/systemd/network/10-netplan-ens18.network", ens19=default, ens20=default)
    monkeypatch.setattr(prepare, "ip_json", lambda *a: net.routes if "route" in a else [
        {"ifindex": 2, "ifname": "ens18", "addr_info": [net.wan]},
        {"ifindex": 3, "ifname": "ens19", "addr_info": [{"scope": "link", "local": "fe80::1"}]},
        {"ifindex": 4, "ifname": "ens20", "addr_info": [net.given]}])
    return net


def test_unconfigured_cards_take_no_routes(prepare, network):
    prepare.cards()
    text = network.path.read_text()
    assert "UseRoutes=no" in text and "UseDNS=no" in text and "IPv6AcceptRA=no" in text
    prepare.cards()
    assert prepare.commands == [("networkctl", "reload")]


def test_address_given_by_hand_is_not_taken_away(prepare, network):
    del network.given["dynamic"]
    prepare.cards()
    assert network.path.exists() and prepare.commands == []


def test_wan_left_to_ubuntu_keeps_its_gateway(prepare, network):
    network.files(ens18=prepare.DEFAULT_NETWORK)
    prepare.cards()
    assert not network.path.exists()
    # not known yet, at boot
    network.files(ens18="/run/systemd/network/10-netplan-ens18.network")
    network.routes = []
    prepare.cards()
    assert not network.path.exists() and prepare.commands == []


STATIC = "[Network]\nAddress=192.0.2.2/24\n\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.1\n"
LAN = "[Network]\nAddress=10.0.0.1/24\n\n[Route]\nDestination=10.9.0.0/16\nGateway=10.0.0.2\n"


@pytest.mark.parametrize("text, out", [
    (STATIC, True), (LAN, False), ("[Network]\nDHCP=ipv4\n\n[DHCP]\nRouteMetric=100\n", True),
    ("[Network]\nDHCP=ipv6\n", False), ("[Network]\nDHCP=yes\n\n[DHCP]\nUseRoutes=false\n", False),
    ("[Network]\nGateway=192.0.2.1\n", True)])
def test_way_out(prepare, tmp_path, text, out):
    (tmp_path / "x.network").write_text(text)
    assert prepare.way_out(str(tmp_path / "x.network")) is out


def test_wan_no_longer_configured_gets_its_gateway_back(prepare, network, tmp_path):
    wan, lan = tmp_path / "10-netplan-wan.network", tmp_path / "10-netplan-lan.network"
    wan.write_text(STATIC)
    lan.write_text(LAN)
    network.files(ens18=wan, ens19=lan, ens20=prepare.DEFAULT_NETWORK)
    prepare.cards()
    assert network.path.exists()
    # the provider does not answer: the WAN is still the configured one
    network.routes = []
    prepare.cards()
    assert network.path.exists()
    # networkd has not looked at a card yet
    network.files(ens18=prepare.DEFAULT_NETWORK, ens19=lan, ens20=prepare.DEFAULT_NETWORK)
    (tmp_path / "links" / "9").write_text("ADMIN_STATE=pending\n")
    prepare.cards()
    assert network.path.exists() and len(prepare.commands) == 1
    (tmp_path / "links" / "9").unlink()
    # a clone: the WAN's file matches no card, its address is a lease
    network.wan["dynamic"] = True
    prepare.cards()
    assert not network.path.exists() and len(prepare.commands) == 2
    # its gateway came back through Ubuntu's file: left alone
    network.routes = [{"dst": "default", "dev": "ens18"}]
    prepare.cards()
    assert not network.path.exists() and len(prepare.commands) == 2
