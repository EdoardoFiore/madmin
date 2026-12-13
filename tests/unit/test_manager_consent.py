"""Support access for the manager decided by the customer (2.44.0):
policy.json (consent 1-24 h, standing "sempre consentita", refused requests),
the shared rule protocol.support_allowance, and the support commands that
refuse without it and end with the consent."""
import asyncio
import os
import stat
import time
from datetime import datetime, timedelta, timezone

import pytest

from config import get_settings
from core.madmind import client as madmind
from core.madmind import host
from core.manager import client as mclient
from core.manager import identity, policy, protocol, support
from core.manager.commands import CommandContext, CommandError
from core.manager.identity import ManagerIdentity


@pytest.fixture(autouse=True)
def data_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    return tmp_path


def ctx():
    return CommandContext(cmd_id="c1", operator="op", manager_host="manager.example")


# --- the rule both sides apply ---

def test_support_allowance_rule():
    now = 1_000_000
    assert protocol.support_allowance(None, "ui", now) is None
    assert protocol.support_allowance({}, "ui", now) is None
    assert protocol.support_allowance({"standing": {"ui": True}}, "ui", now) == float("inf")
    assert protocol.support_allowance({"standing": {"ui": True}}, "ssh", now) is None
    c = {"consent": {"ui": True, "ssh": False, "until": now + 60}}
    assert protocol.support_allowance(c, "ui", now) == now + 60
    assert protocol.support_allowance(c, "ssh", now) is None
    assert protocol.support_allowance(c, "ui", now + 60) is None           # ended
    assert protocol.support_allowance({"consent": {"ui": True, "until": True}}, "ui", now) is None
    assert protocol.support_allowance({"consent": {"ui": "yes", "until": now + 60}}, "ui", now) is None
    assert protocol.support_allowance({"standing": {"x": True}}, "x", now) is None


# --- policy.json ---

def test_empty_policy():
    assert policy.state() == {"consent": None, "standing": {"ui": False, "ssh": False}, "rejected": []}
    assert policy.allowance("ui") is None and policy.allowance("ssh") is None


def test_consent_limits():
    with pytest.raises(ValueError):
        policy.give_consent(False, False, 2, "admin")
    with pytest.raises(ValueError):
        policy.give_consent(True, False, 0, "admin")
    with pytest.raises(ValueError):
        policy.give_consent(True, False, protocol.SUPPORT_CONSENT_HOURS_MAX + 1, "admin")


def test_consent_then_withdraw(data_dir):
    now = time.time()
    c = policy.give_consent(True, False, 2, "admin", request_id="req-1", now=now)
    assert c["ui"] and not c["ssh"] and c["until"] == int(now + 7200) and c["request_id"] == "req-1"
    assert policy.state(now)["consent"] == {"ui": True, "ssh": False, "until": int(now + 7200), "request_id": "req-1"}
    assert policy.allowance("ui", now) == int(now + 7200) and policy.allowance("ssh", now) is None
    path = data_dir / "manager" / "policy.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert policy.withdraw_consent()["ui"] is True
    assert policy.consent() is None and policy.allowance("ui") is None


def test_consent_reason_goes_to_the_manager():
    now = time.time()
    c = policy.give_consent(True, True, 1, "admin", request_id="req-2", now=now, reason="  VPN giù da stamattina  ")
    assert c["reason"] == "VPN giù da stamattina"
    assert policy.state(now)["consent"]["reason"] == "VPN giù da stamattina"
    policy.give_consent(True, False, 1, "admin", now=now, reason="x" * 900)
    assert len(policy.state(now)["consent"]["reason"]) == protocol.SUPPORT_REASON_MAX
    policy.give_consent(True, False, 1, "admin", now=now)
    assert "reason" not in policy.state(now)["consent"] and policy.consent(now)["reason"] == ""


def test_consent_expires():
    now = time.time()
    policy.give_consent(True, True, 1, "admin", now=now - 3601)
    assert policy.consent() is None and policy.allowance("ssh") is None
    assert policy.expire() is True and policy.expire() is False


def test_standing():
    policy.set_standing(False, True, "admin")
    assert policy.allowance("ssh") == float("inf") and policy.allowance("ui") is None
    assert policy.state()["standing"] == {"ui": False, "ssh": True}
    policy.set_standing(False, False, "admin")
    assert policy.allowance("ssh") is None


def test_rejected_keeps_the_last():
    for i in range(protocol.SUPPORT_REJECTED_KEEP + 5):
        policy.reject(f"r{i}")
    rows = policy.rejected()
    assert len(rows) == protocol.SUPPORT_REJECTED_KEEP and rows[-1] == f"r{protocol.SUPPORT_REJECTED_KEEP + 4}"
    policy.reject("r10")                      # again: moved to the end, not doubled
    assert policy.rejected().count("r10") == 1 and policy.rejected()[-1] == "r10"


def test_unreadable_policy_is_empty(data_dir):
    identity.write_private("policy.json", b"{not json")
    assert policy.state()["consent"] is None


def test_policy_goes_with_the_identity():
    policy.set_standing(True, True, "admin")
    identity.remove_identity()
    assert policy.allowance("ui") is None


# --- the commands ---

def test_allowed_until():
    with pytest.raises(CommandError) as e:
        support._allowed_until("ui", 60)
    assert e.value.code == protocol.ERR_PRECONDITION
    policy.give_consent(True, False, 1, "admin")
    end = support._allowed_until("ui", 600)          # asked 10 hours, consent 1 hour
    assert end - datetime.now(timezone.utc) <= timedelta(hours=1, seconds=2)
    end = support._allowed_until("ui", 5)
    assert end - datetime.now(timezone.utc) <= timedelta(minutes=5, seconds=2)
    with pytest.raises(CommandError):
        support._allowed_until("ssh", 60)
    policy.set_standing(False, True, "admin")
    end = support._allowed_until("ssh", 600)         # standing: what was asked
    assert end - datetime.now(timezone.utc) > timedelta(hours=9)


def test_support_commands_are_version_2():
    from core.manager import commands
    caps = commands.capabilities()
    assert caps[protocol.CMD_SUPPORT_UI_OPEN] == 2 and caps[protocol.CMD_SUPPORT_SSH_GRANT] == 2


@pytest.fixture
def madmind_mock(monkeypatch):
    c = madmind.MockMadmindClient()
    monkeypatch.setattr(host, "get_client", lambda: c)
    monkeypatch.setattr(mclient.manager_agent, "identity", ManagerIdentity(
        instance_id="inst", manager_url="https://manager.example:8443", revoked=False,
        enrolled_at="", backup_passphrase="x"))
    identity.write_private("ssh_ca.pub", b"ssh-ed25519 AAAA manager\n")
    return c


def test_ssh_grant_needs_consent_and_ends_with_it(madmind_mock):
    with pytest.raises(CommandError) as e:
        asyncio.run(support._ssh_grant(support.SshGrantArgs(minutes=120), ctx()))
    assert e.value.code == protocol.ERR_PRECONDITION
    assert not [t for t in madmind_mock.host_tasks if t.get("action") == "ssh_grant"]

    policy.give_consent(False, True, 1, "admin")
    out = asyncio.run(support._ssh_grant(support.SshGrantArgs(minutes=120), ctx()))
    expires = datetime.fromisoformat(out["expires_at"])
    assert expires - datetime.now(timezone.utc) <= timedelta(hours=1, seconds=2)   # the consent's end
    assert support.ssh_grant_active()

    # Withdrawn: the grant goes now (the UI accounts need the database: tests/api)
    policy.withdraw_consent()
    closed = asyncio.run(support.end_support(support.not_standing(["ssh"])))
    assert "ssh" in closed and not support.ssh_grant_active()
    assert madmind_mock.host_tasks[-1] == {"action": "ssh_revoke"}


class _FakeSession:
    """Stands in for the database: keeps what _ui_open adds."""
    added: list = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def add(self, row):
        _FakeSession.added.append(row)

    async def commit(self):
        pass

    async def refresh(self, row):
        pass


def test_ui_account_expires_with_the_consent(monkeypatch):
    """The support account's expiry is an aware datetime (User.expires_at is
    timestamptz: a naive one fails the INSERT) and ends with the consent."""
    import core.database
    from core.manager.support import UiOpenArgs
    _FakeSession.added = []
    monkeypatch.setattr(core.database, "async_session_maker", _FakeSession)
    monkeypatch.setattr(support, "_new_ticket", lambda user_id: "ticket")
    with pytest.raises(CommandError):
        asyncio.run(support._ui_open(UiOpenArgs(minutes=120), ctx()))
    policy.give_consent(True, False, 1, "admin")
    out = asyncio.run(support._ui_open(UiOpenArgs(minutes=120), ctx()))
    user = _FakeSession.added[-1]
    assert user.is_manager_support and user.expires_at.tzinfo is not None
    left = user.expires_at - datetime.now(timezone.utc)
    assert timedelta(minutes=59) < left <= timedelta(hours=1, seconds=2)
    assert out["ticket"] == "ticket" and datetime.fromisoformat(out["expires_at"]).tzinfo is not None


def test_not_standing():
    policy.set_standing(True, False, "admin")
    assert support.not_standing(["ui", "ssh"]) == ["ssh"]


def test_support_request_from_the_answer():
    future = int(time.time()) + 600
    ok = {"id": "req-1", "operator": "mario", "reason": "ticket 42", "kinds": ["ssh", "x", "ui"], "expires_at": future}
    assert mclient._support_request(ok) == {"id": "req-1", "operator": "mario", "reason": "ticket 42",
                                            "kinds": ["ui", "ssh"], "expires_at": future}
    assert mclient._support_request({**ok, "kinds": ["x"]}) is None
    assert mclient._support_request({**ok, "expires_at": int(time.time()) - 1}) is None
    assert mclient._support_request({**ok, "id": ""}) is None
    assert mclient._support_request({**ok, "expires_at": True}) is None
    assert mclient._support_request("x") is None
    long = mclient._support_request({**ok, "reason": "r" * 2000, "operator": "o" * 500})
    assert len(long["reason"]) == 500 and len(long["operator"]) == 100



# --- link modes (2.46.0) ---

def test_presence_mode_ends_support():
    assert policy.mode() == protocol.MODE_MANAGED
    policy.give_consent(True, True, 4, "admin")
    policy.set_standing(True, False, "admin")
    policy.set_mode(protocol.MODE_PRESENCE, "admin")
    assert policy.mode() == protocol.MODE_PRESENCE
    assert policy.consent() is None
    # The standing choice stays, but gives nothing while presence only
    assert policy.standing()["ui"] and policy.allowance("ui") is None
    policy.set_mode(protocol.MODE_MANAGED, "admin")
    assert policy.allowance("ui") == float("inf")
    with pytest.raises(ValueError):
        policy.set_mode("everything", "admin")


async def test_commands_refused_in_presence():
    from core.manager import commands
    exp = int(time.time()) + 60
    policy.set_mode(protocol.MODE_PRESENCE, "admin")
    res = await commands.execute("c1", {"name": protocol.CMD_SUPPORT_UI_OPEN, "args": {}, "exp": exp}, "m")
    assert protocol.error_parts(res)[0] == protocol.ERR_PRECONDITION
    res = await commands.execute("c2", {"name": protocol.CMD_PING, "args": {}, "exp": exp}, "m")
    assert res.get("ok") is True


def test_repository_kept_after_leaving():
    identity.write_private("ca.pem", b"CA")
    identity.write_private("state.json", b"{}")
    identity.write_private("identity.pem", b"ID")
    identity.save_repo("https://manager.example:8443", "iid", b"CERT", b"KEY")
    identity.remove_identity(keep_ca=True)
    repo = identity.load_repo()
    assert repo["url"] == "https://manager.example:8443" and repo["instance_id"] == "iid"
    assert identity.read_file("ca.pem") == b"CA" and identity.read_file("identity.pem") is None
    identity.remove_repo()
    assert identity.load_repo() is None
    assert identity.read_file("ca.pem") is None and identity.read_file("repo_identity.pem") is None


def test_repository_goes_with_a_new_enrollment_ca():
    identity.write_private("ca.pem", b"CA")
    identity.write_private("state.json", b"{}")
    identity.save_repo("https://m:8443", "iid", b"C", b"K")
    identity.remove_repo()
    # Enrolled (state.json): the CA is the enrollment's, it stays
    assert identity.read_file("ca.pem") == b"CA"


async def test_leaving_refused_with_licenses(monkeypatch):
    from core.manager import enroll, licenses
    monkeypatch.setattr(licenses, "license_ids", lambda: ["lic-1"])
    with pytest.raises(enroll.LicensesActive):
        enroll.check_no_licenses()
    with pytest.raises(enroll.LicensesActive):
        await enroll.unenroll(notify=False, force=False)
    with pytest.raises(enroll.LicensesActive):
        await enroll.disconnect_keep_repo()
