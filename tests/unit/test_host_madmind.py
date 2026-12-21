"""The machine through madmind (2.36.0): MADMIN's update, OS packages, reboot
and support SSH for the manager agent, the ports of sshd."""
import asyncio
import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from config import get_settings
from core.madmind import client as madmind
from core.madmind import host
from core.manager import identity, inventory, osactions, protocol, sshd, support, update
from core.manager.commands import CommandContext, CommandError
from core.system import ssh

CORE = Path(__file__).resolve().parents[2] / "backend" / "core"


@pytest.fixture
def mock(monkeypatch, tmp_path):
    c = madmind.MockMadmindClient()
    monkeypatch.setattr(host, "get_client", lambda: c)
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    monkeypatch.setattr(ssh, "_cache", None)
    for m in (osactions, update):
        monkeypatch.setattr(m, "build_info", lambda: {"layout": 1, "release_id": "2.36.0+aaa"})
    return c


def ctx():
    return CommandContext("0f8fad5b-d9cb-469f-a165-70867728950e", "ann", "manager")


def refuse(monkeypatch, mock, code):
    async def call(method, params=None, timeout=None):
        raise madmind.MadmindError(code, "no")
    monkeypatch.setattr(mock, "call", call)


def test_ssh_ports(mock, monkeypatch):
    assert asyncio.run(ssh.ssh_ports()) == []            # no OpenSSH server
    mock.host_output["sshd"] = "port 2222\nport 22\naddressfamily any\nport 22"
    assert asyncio.run(ssh.ssh_ports()) == []            # cached
    monkeypatch.setattr(ssh, "_cache", None)
    assert asyncio.run(ssh.ssh_ports()) == [22, 2222]
    monkeypatch.setattr(ssh, "_cache", None)
    refuse(monkeypatch, mock, "failed")
    assert asyncio.run(ssh.ssh_ports()) == [22]          # protected anyway


def test_update(mock, monkeypatch, tmp_path):
    from core.manager.client import manager_agent
    monkeypatch.setattr(manager_agent, "identity", object())
    seen = {}

    monkeypatch.setattr(update.updates, "source",
                        lambda: {"kind": "manager", "url": "https://m.example/agent", "ssl": lambda: None})

    async def no_index(_dest):
        return False
    monkeypatch.setattr(update.updates, "fetch_for_install", no_index)

    def download(url, _ssl, sha256, dest, report):
        Path(dest).parent.mkdir(parents=True)
        Path(dest).write_bytes(b"release")
        seen["dest"], seen["url"] = dest, url
    monkeypatch.setattr(update, "_download", download)
    sha = hashlib.sha256(b"release").hexdigest()
    args = update.UpdateArgs(release_id="2.37.0+bbb", sha256=sha)
    out = asyncio.run(update._update(args, ctx()))
    assert out["unit"] == "madmin-update" and out["started"]
    assert seen["dest"] == str(tmp_path / "downloads" / "2.37.0+bbb.release") and not Path(seen["dest"]).exists()
    assert seen["url"] == "https://m.example/agent/releases/2.37.0%2Bbbb"
    assert mock.host_tasks == [{"action": "update", "release_id": "2.37.0+bbb", "sha256": sha,
                                "command_id": ctx().cmd_id, "deadline": None}]
    mock.host["update"] = {"result": "verifying", "release_id": "2.37.0+bbb", "log_tail": "x", "pid": 1}
    state = asyncio.run(update.update_state())
    assert state["result"] == "verifying" and "log_tail" not in state and "pid" not in state
    assert asyncio.run(update.confirm("2.37.0+bbb")) is True
    with pytest.raises(CommandError) as e:
        asyncio.run(update._update(args, ctx()))
    assert e.value.code == protocol.ERR_BUSY


def test_upgrade_follows_its_job(mock):
    mock.host["job"] = {"state": "done", "scope": "security", "changed": 2, "pid": 7}
    out = asyncio.run(osactions._os_upgrade(osactions.UpgradeArgs(scope="security"), ctx()))
    assert out["changed"] == 2 and "pid" not in out
    assert mock.host_tasks == []                         # sent again after a restart: not started twice
    mock.host["job"] = {"state": "failed", "code": "busy", "detail": "another update is running"}
    with pytest.raises(CommandError) as e:
        asyncio.run(osactions._os_upgrade(osactions.UpgradeArgs(scope="all"), ctx()))
    assert e.value.code == protocol.ERR_BUSY


def test_reboot_once(mock, monkeypatch):
    args = osactions.RebootArgs(delay_minutes=5, reason="new\tkernel  now")
    out = asyncio.run(osactions._os_reboot(args, ctx()))
    assert out["delay_minutes"] == 5 and "rebooted" not in out
    assert mock.host_tasks == [{"action": "reboot", "delay_minutes": 5, "reason": "new kernel now (ann)"}]
    # the same command again, after the boot
    assert asyncio.run(osactions._os_reboot(args, ctx()))["rebooted"] is True and len(mock.host_tasks) == 1
    other = CommandContext("1f8fad5b-d9cb-469f-a165-70867728950e", "ann", "manager")
    real = mock.call

    async def busy(method, params=None, timeout=None):
        if method == "host_task":
            raise madmind.MadmindError("busy", "another update is running")
        return await real(method, params, timeout)
    monkeypatch.setattr(mock, "call", busy)
    for _ in range(2):      # refused: asked again it is tried again
        with pytest.raises(CommandError) as e:
            asyncio.run(osactions._os_reboot(args, other))
        assert e.value.code == protocol.ERR_BUSY


def test_reboot_records_the_interfaces(mock, monkeypatch):
    monkeypatch.setattr(osactions, "physical_up", lambda: ["eth0", "eth1"])
    asyncio.run(osactions.reboot(0, "dal\tpannello (ann)"))
    assert mock.host_tasks == [{"action": "reboot", "delay_minutes": 0, "reason": "dal pannello (ann)"}]
    assert identity.read_file(osactions.REBOOT_INTERFACES) == b'["eth0", "eth1"]'


def test_reboot_refused_while_busy(mock, monkeypatch):
    async def busy():
        return "aggiornamento di MADMIN in corso"
    monkeypatch.setattr(osactions, "_busy", busy)
    with pytest.raises(CommandError) as e:
        asyncio.run(osactions.check_reboot())
    assert e.value.code == protocol.ERR_PRECONDITION and mock.host_tasks == []


def _trial(mock, monkeypatch, managed=False, up=("eth0",)):
    import os
    mock.host["kernel"] = {"result": "pending", "kernel": os.uname().release, "entry": "x"}
    monkeypatch.setattr(madmind, "get_client", lambda: mock)
    monkeypatch.setattr(osactions, "_managed", lambda: managed)
    monkeypatch.setattr(osactions, "physical_up", lambda: list(up))
    monkeypatch.setattr(osactions, "KERNEL_CONFIRM_AFTER", 0)
    monkeypatch.setattr(osactions, "_CONFIRM_POLL", 0)
    identity.write_private(osactions.REBOOT_INTERFACES, b'["eth0"]')


def confirmed(mock):
    return [t for t in mock.host_tasks if t["action"] == "kernel_confirm"]


def test_kernel_confirmed_locally_without_manager(mock, monkeypatch):
    _trial(mock, monkeypatch)
    asyncio.run(osactions.local_kernel_confirm())
    assert len(confirmed(mock)) == 1


def test_kernel_left_to_the_manager(mock, monkeypatch):
    _trial(mock, monkeypatch, managed=True)
    asyncio.run(osactions.local_kernel_confirm())
    assert confirmed(mock) == []


def test_kernel_not_confirmed_when_an_interface_stays_down(mock, monkeypatch):
    _trial(mock, monkeypatch, up=())

    async def run():
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(osactions.local_kernel_confirm(), 0.2)
    asyncio.run(run())
    assert confirmed(mock) == []     # madmin-boot-check goes back to the previous kernel


def test_services_and_kernel(mock, monkeypatch):
    mock.host_output["needrestart"] = ("NEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: ssh.service\n"
                                       "NEEDRESTART-SVC: a;b.service\nNEEDRESTART-UCSTA: 1")
    assert asyncio.run(osactions.needrestart_state()) == {
        "kernel_outdated": True, "microcode_outdated": False, "restart_services": ["ssh.service"]}
    out = asyncio.run(osactions._os_services_restart(
        osactions.ServicesRestartArgs(services=["ssh.service"]), ctx()))
    assert out["restarted"] == ["ssh.service"] and out["skipped"] == []
    mock.host["kernel"] = {"result": "pending", "kernel": "1.2.3-other", "entry": "x"}
    assert asyncio.run(osactions.kernel_state())["result"] == "pending"
    assert asyncio.run(osactions.kernel_confirm("1.2.3-other")) is False     # not the one running


def test_upgrades_cached(mock, monkeypatch):
    sim = ("Inst libc6 [2.41-1] (2.41-2 Ubuntu:26.04/resolute-security [amd64])\n"
           "Inst new-pkg (1.0 Ubuntu:26.04/resolute-updates [all])")
    monkeypatch.setattr(inventory, "_run_c", lambda *a, **k: "")
    monkeypatch.setattr(inventory, "_packages_stamp", lambda: (1.0, 2.0))
    monkeypatch.setattr(inventory, "_apt_cache", {"stamp": None, "data": {}})
    with pytest.raises(RuntimeError):
        asyncio.run(inventory.section_upgrades())
    mock.host_output["upgrades"] = sim
    items = asyncio.run(inventory.collect_section("upgrades"))
    assert [(i["name"], i["all"], i["reboot"]) for i in items] == [("libc6", True, True), ("new-pkg", True, False)]
    mock.host_output.clear()
    assert asyncio.run(inventory.section_upgrades()) == items


def test_support_ssh(mock, monkeypatch, tmp_path):
    identity.write_private("ssh_ca.pub", b"ssh-ed25519 AAAA manager\n")
    # The CA is pinned at enrollment (a root action), not on each grant (audit lead 1).
    asyncio.run(sshd.ensure_configured())
    assert mock.host_tasks[-1] == {"action": "ssh_trust", "ca": "ssh-ed25519 AAAA manager"}
    end = asyncio.run(support._grant("inst", datetime.now(timezone.utc) + timedelta(minutes=30)))
    # A grant only opens the principal window; it does not re-trust the CA.
    assert mock.host_tasks[-1] == {"action": "ssh_grant", "instance_id": "inst", "expires_at": int(end.timestamp())}
    assert support.ssh_grant_active() and end - datetime.now(timezone.utc) < timedelta(minutes=31)
    asyncio.run(support._revoke_grant())
    assert mock.host_tasks[-1] == {"action": "ssh_revoke"} and not support.ssh_grant_active()
    refuse(monkeypatch, mock, "unavailable")
    with pytest.raises(RuntimeError):
        asyncio.run(sshd.revoke())


def _no_support_users(monkeypatch):
    async def none(*a, **k):
        return []
    monkeypatch.setattr(support, "_delete_support_users", none)


def test_leaving_removes_the_ssh_ca(mock, monkeypatch):
    """Unenroll, disconnect, revocation: the CA goes even if the grant could
    not be revoked."""
    _no_support_users(monkeypatch)
    asyncio.run(support.cleanup_all())
    assert [t["action"] for t in mock.host_tasks] == ["ssh_revoke", "ssh_forget"]
    mock.host_tasks.clear()

    async def no_revoke():
        raise RuntimeError("no")
    monkeypatch.setattr(sshd, "revoke", no_revoke)
    asyncio.run(support.cleanup_all())
    assert [t["action"] for t in mock.host_tasks] == ["ssh_forget"]


def test_stale_ssh_ca_removed_at_startup(mock, monkeypatch, tmp_path):
    dropin = tmp_path / "20-madmin-manager.conf"
    monkeypatch.setattr(sshd, "DROPIN", str(dropin))
    who = {"identity": None}

    def load():
        if isinstance(who["identity"], Exception):
            raise who["identity"]
        return who["identity"]
    monkeypatch.setattr(identity, "load_identity", load)
    asyncio.run(support.drop_stale_trust())
    assert mock.host_tasks == []                          # nothing in sshd
    dropin.write_text("x")
    for keep in (SimpleNamespace(revoked=False), identity.ManagerIdentityError("unreadable")):
        who["identity"] = keep
        asyncio.run(support.drop_stale_trust())
        assert mock.host_tasks == []
    for gone in (None, SimpleNamespace(revoked=True)):
        who["identity"] = gone
        asyncio.run(support.drop_stale_trust())
        assert mock.host_tasks.pop() == {"action": "ssh_forget"}


def test_ssh_refresh_says_when_it_failed(mock, monkeypatch, capsys):
    from core.manager import __main__ as cli
    who = {"identity": SimpleNamespace(revoked=False)}
    monkeypatch.setattr(identity, "load_identity", lambda: who["identity"])
    assert asyncio.run(cli._ssh_refresh(None)) == 1       # no CA received
    identity.write_private("ssh_ca.pub", b"ssh-ed25519 AAAA manager\n")
    capsys.readouterr()
    assert asyncio.run(cli._ssh_refresh(None)) == 0
    assert mock.host_tasks[-1]["action"] == "ssh_trust" and "installata" in capsys.readouterr().out
    refuse(monkeypatch, mock, "failed")
    assert asyncio.run(cli._ssh_refresh(None)) == 1
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("ERRORE")
    who["identity"] = SimpleNamespace(revoked=True)
    assert asyncio.run(cli._ssh_refresh(None)) == 1


def test_core_runs_no_privileged_command():
    """What is left reads what any user may read (dpkg-query, apt-cache,
    systemctl is-active, ip route get, journalctl)."""
    allowed = {"audit/service.py", "firewall/fastpath.py", "firewall/ir_vpn.py", "firewall/natpool.py",
               "manager/inventory.py", "manager/osactions.py", "network/utils.py", "services/service.py",
               "system/service.py"}
    found = {f.relative_to(CORE).as_posix() for f in CORE.rglob("*.py")
             if re.search(r"subprocess\.(run|Popen|call)|create_subprocess|os\.system", f.read_text())}
    assert found == allowed


def test_install_uploaded(mock, monkeypatch, tmp_path):
    """A .release the local administrator uploaded: no download, no index,
    installed like by hand (madmind: no --from-repo, gate without the manager)."""
    sha = hashlib.sha256(b"release").hexdigest()
    dest = tmp_path / "downloads" / "2.37.0+bbb.release"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"release")
    called = []
    monkeypatch.setattr(update, "_download", lambda *a: called.append("download"))

    async def fetch(_dest):
        called.append("index")
        return True
    monkeypatch.setattr(update.updates, "fetch_for_install", fetch)
    out = asyncio.run(update.install("2.37.0+bbb", sha, "0123456789ab", uploaded=True))
    assert out["started"] and called == [] and not dest.exists()
    assert mock.host_tasks == [{"action": "update", "release_id": "2.37.0+bbb", "sha256": sha,
                                "command_id": "0123456789ab", "deadline": None, "manual": True}]
    with pytest.raises(CommandError) as e:      # from a repository, without one
        asyncio.run(update.install("2.38.0+ccc", sha, "0123456789ab"))
    assert e.value.code == protocol.ERR_PRECONDITION
