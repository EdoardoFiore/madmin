"""OpenVPN servers with user name and password (2.57.0): who gets in, what
madmind is told, sessions closed when an account ends."""
import asyncio
import uuid
from types import SimpleNamespace as NS

import pytest

from core.identity import api as identity
from core.madmind.client import MadmindError, MockMadmindClient
from core.identity.models import IdentityAccount
from modules.openvpn import auth, sync
from test_openvpn_sync import _client, _server, _srv_spec

ACCOUNT = IdentityAccount(subject="s", login="mrossi", provider_id=uuid.uuid4())


class Session:
    """One client row: (account_id, suspended, require_totp) or None."""

    def __init__(self, row):
        self.row = row

    async def execute(self, _q):
        return NS(first=lambda: self.row)

    async def get(self, _model, key):
        return ACCOUNT if key == ACCOUNT.id else None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        pass


def req(**kw):
    return {**dict(id=7, instance="office", common_name="laptop", username="ACME\\mrossi", password="s3cret",
                   state="password", address="198.51.100.7", reauth=False, session_id="c2Vzc2lvbi0x"), **kw}


@pytest.fixture(autouse=True)
def verdicts(monkeypatch):
    v = {"password": "ok", "token": "ok", "asked": [], "keys": []}

    async def verify_password(_s, account_id, password, use=None, second_factor=False, code=None,
                              login_key=None):
        v["keys"].append(login_key)
        v["asked"].append(("password", password, use) + ((code,) if second_factor else ()))
        return identity.Verdict(v["password"])

    async def still_valid(_s, account_id, login_key):
        v["keys"].append(login_key)
        v["asked"].append(("token",))
        return identity.Verdict(v["token"])
    monkeypatch.setattr(identity, "verify_password", verify_password)
    monkeypatch.setattr(identity, "still_valid", still_valid)
    return v


def decide(row=(ACCOUNT.id, False, False), **kw):
    return asyncio.run(auth.decide(Session(row), req(**kw)))


def test_password(verdicts):
    assert decide()[0] is True
    assert verdicts["asked"] == [("password", "s3cret", "vpn")]
    verdicts["password"] = "credentials"
    assert decide() == (False, "wrong user name or password", "credentials")
    verdicts["password"] = "unreachable"
    assert decide()[1].startswith("TEMP:")  # the client tries again, keeps the password


def test_the_certificate_comes_first(verdicts):
    """No password is tried for a client that is not this account's."""
    assert decide(row=None)[0] is False
    assert decide(row=(None, False, False))[0] is False
    assert decide(row=(uuid.uuid4(), False, False))[0] is False
    for state in ("password", "token"):  # left the directory's group
        assert decide(row=(ACCOUNT.id, True, False), state=state)[::2] == (False, "suspended")
    assert decide(username="bob")[0] is False
    assert decide(username="")[0] is False
    assert verdicts["asked"] == []


def test_token(verdicts):
    assert decide(state="token")[0] is True
    assert verdicts["asked"] == [("token",)]
    verdicts["token"] = "disabled"
    assert decide(state="token") == (False, "account disabled", "disabled")
    verdicts["token"] = "credentials"  # its sessions were closed: password again
    assert decide(state="token")[1].startswith("SESSION:")
    for state in ("expired", None, "anything"):
        ok, reason, _ = decide(state=state)
        assert not ok and reason.startswith("SESSION:")


def test_a_token_belongs_to_its_login(verdicts):
    decide()
    decide(state="token")
    decide(state="token", session_id="another")
    decide(state="token", common_name="phone")
    decide(state="token", session_id="")
    login, same, *others = verdicts["keys"]
    assert login == same and len(login) == 64
    assert login not in others and others[-1] == ""


def test_one_time_code(verdicts):
    asks = (ACCOUNT.id, False, True)
    both = "SCRV1:czNjcmV0:MTIzNDU2"  # s3cret, 123456
    assert decide(row=asks, password=both)[0] is True
    assert decide(row=asks)[0] is True  # an old profile: no code, core.identity refuses it
    assert decide(password=both)[0] is True  # no longer asked for: ignored
    assert verdicts["asked"] == [("password", "s3cret", "vpn", "123456"), ("password", "s3cret", "vpn", ""),
                                 ("password", "s3cret", "vpn")]
    # not said which one was wrong
    verdicts["password"] = "credentials"
    wrong = decide(row=asks, password=both)
    verdicts["password"] = "code"
    assert wrong[1] == decide(row=asks, password=both)[1] == identity.MESSAGES["code"]
    # connected before the codes were asked for
    assert decide(row=asks, state="token")[1].startswith("SESSION:")
    for odd in ("SCRV1:", "SCRV1:a:b", "SCRV1:/w==:MQ==", "p:SCRV1:YQ==:MQ=="):
        assert auth.split_code(odd) == (odd, "")


def test_answer_and_errors(monkeypatch, caplog):
    from core import database
    from core.events import service as events
    client, seen = MockMadmindClient(), []
    monkeypatch.setattr(auth, "get_client", lambda: client)
    monkeypatch.setattr(database, "async_session_maker", lambda: Session((ACCOUNT.id, False, False)))
    monkeypatch.setattr(events, "emit", lambda *a, **k: seen.append((a, k)))
    asyncio.run(auth.handle(req()))
    assert client.ovpn_answers == [{"id": 7, "allow": True, "reason": ""}]
    assert seen[0][0][1] == "openvpn.login"

    async def broken(*_a, **_k):
        raise RuntimeError("bind value 's3cret'")
    monkeypatch.setattr(identity, "verify_password", broken)
    asyncio.run(auth.handle(req()))
    assert client.ovpn_answers[-1]["allow"] is False and client.ovpn_answers[-1]["reason"].startswith("TEMP:")
    assert "s3cret" not in caplog.text and "s3cret" not in repr(seen)


def test_spec_and_profile():
    assert _srv_spec(_server(), [_client()])["server"]["user_auth"] is False
    assert _srv_spec(_server(auth_mode="cert"), [])["server"]["user_auth"] is False
    assert _srv_spec(_server(auth_mode="cert_password"), [])["server"]["user_auth"] is True
    # a value from a tampered archive asks for more, not for less
    assert _srv_spec(_server(auth_mode="?"), [])["server"]["user_auth"] is True


def test_logins_waited_for_even_if_madmind_is_down(monkeypatch):
    spec = _srv_spec(_server(auth_mode="cert_password"), [])

    async def desired(_s, up=None, down=None):
        return [spec], {}

    async def off(*_a, **_k):
        raise MadmindError("unavailable", "off")
    monkeypatch.setattr(sync, "desired", desired)
    monkeypatch.setattr(sync, "get_client", lambda: NS(call=off))

    async def go():
        sync.logins_wanted.clear()
        with pytest.raises(sync.OvpnSyncError):
            await sync.apply(None)
        assert sync.logins_wanted.is_set()
        spec["server"]["user_auth"] = False
        with pytest.raises(sync.OvpnSyncError):
            await sync.apply(None)
        assert not sync.logins_wanted.is_set()
    asyncio.run(go())


def test_disconnect_tells_when_it_could_not(monkeypatch):
    killed = []

    async def call(method, params=None, timeout=None):
        if method == "ovpn_status":
            return {"instances": [{"id": "office", "active": True}, {"id": "old", "active": False}]}
        killed.append((params["id"], params["common_name"]))
        return {"killed": False}
    monkeypatch.setattr(sync, "get_client", lambda: NS(call=call))
    asyncio.run(sync.disconnect([("office", "laptop"), ("old", "laptop")]))
    assert killed == [("office", "laptop")]

    async def off(*_a, **_k):
        raise MadmindError("unavailable", "off")
    monkeypatch.setattr(sync, "get_client", lambda: NS(call=off))
    with pytest.raises(MadmindError):
        asyncio.run(sync.disconnect([("office", "laptop")]))
    monkeypatch.setattr(sync, "get_client", lambda: NS(call=call))
    killed.clear()
    asyncio.run(sync.disconnect([("office", "laptop")], connected_only=True))
    assert killed == []  # not connected: nothing asked
    asyncio.run(sync.disconnect([]))  # nothing to close: madmind not needed
