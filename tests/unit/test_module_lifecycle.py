"""Activation, takeover and deactivation of the modules go through madmind
(module_task, 2.31.0): no command and no system file in the hooks."""
import asyncio
import importlib
import re
from pathlib import Path

import pytest

from core.madmind import modules as lifecycle
from core.madmind.client import MadmindError, MockMadmindClient

BACKEND = Path(__file__).resolve().parents[2] / "backend"
PURGED = ["wireguard", "openvpn", "strongswan", "dns", "dhcp"]


class Daemon(MockMadmindClient):
    def __init__(self, reply=None, fail=False):
        super().__init__()
        self.calls, self.reply, self.fail = [], reply or {"done": [], "warnings": []}, fail

    async def call(self, method, params=None, timeout=None):
        self.calls.append((method, params))
        if method == "module_task":
            if self.fail:
                raise MadmindError("failed", "no unit")
            return self.reply
        return await super().call(method, params, timeout)


@pytest.fixture
def daemon(monkeypatch, tmp_path):
    from config import get_settings
    from core.madmind import client
    d = Daemon()
    monkeypatch.setattr(client, "get_client", lambda: d)
    monkeypatch.setattr(lifecycle, "get_client", lambda: d)
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    return d


def hook(module, name):
    return importlib.import_module(f"modules.{module}.hooks.{name}").run


@pytest.mark.parametrize("module", PURGED)
def test_on_disable_empties_then_purges(daemon, module):
    assert asyncio.run(hook(module, "on_disable")()) is True
    methods = [m for m, _ in daemon.calls]
    assert len(methods) == 2 and methods[0].endswith("_apply") and methods[1] == "module_task", methods
    assert daemon.calls[1][1] == {"module": module, "action": "purge"}


@pytest.mark.parametrize("module", ["openvpn", "strongswan", "dns", "dhcp"])
def test_post_install_sets_up(daemon, module):
    assert asyncio.run(hook(module, "post_install")()) is True
    assert daemon.calls == [("module_task", {"module": module, "action": "setup"})]


def test_what_is_not_done_is_reported(daemon):
    daemon.reply = {"done": ["a"], "warnings": ["b"]}
    assert asyncio.run(hook("dns", "on_disable")()) is False
    daemon.fail = True
    assert asyncio.run(hook("dns", "on_disable")()) is False


def test_takeover_runs_once_and_again_after_a_failure(daemon):
    from modules.dhcp import sync as dhcp
    from modules.strongswan import sync as strongswan
    from modules.wireguard import sync as wireguard
    daemon.fail = True
    asyncio.run(wireguard.migrate_from_wg_quick(["wg0"]))
    daemon.fail = False
    daemon.calls.clear()
    for _ in range(2):
        asyncio.run(wireguard.migrate_from_wg_quick(["wg0"]))
        asyncio.run(strongswan.migrate_from_swanctl())
        asyncio.run(dhcp.migrate_units())
    assert [p for _, p in daemon.calls] == [
        {"module": "wireguard", "action": "migrate", "interfaces": ["wg0"]},
        {"module": "strongswan", "action": "migrate"},
        {"module": "dhcp", "action": "migrate"},
    ]


def test_modules_run_no_privileged_command():
    """Phase 3's exit: what is left is unprivileged (qrencode, dig). The
    reverse proxy's unit, certificates and preflight are phase 4."""
    found = set()
    for f in (BACKEND / "modules").rglob("*.py"):
        module = f.relative_to(BACKEND / "modules").parts[0]
        if module != "reverseproxy" and re.search(r"subprocess|os\.system|create_subprocess", f.read_text()):
            found.add(f.relative_to(BACKEND / "modules").as_posix())
    assert found <= {"wireguard/service.py", "dns/service.py"}, found
