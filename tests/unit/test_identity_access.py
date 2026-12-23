"""Access profiles (2.58.0): the grants of several profiles put together, what
is refused in a profile, client names, clients followed or suspended."""
import asyncio
import uuid
from types import SimpleNamespace as NS

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.identity import access as profiles
from core.identity.models import AccessProfile, GrantWrite, IdentityAccount, ProfileWrite
from modules.openvpn import access

PROVIDER = uuid.uuid4()
ANNA = IdentityAccount(subject="a", login="anna", provider_id=PROVIDER, email="a@acme.test")
BOB = IdentityAccount(subject="b", login="bob", provider_id=PROVIDER, directory_state="disabled")


class Rows:
    """Answers every query with the next list."""

    def __init__(self, *answers):
        self.answers, self.added = list(answers), []

    async def execute(self, _q):
        rows = self.answers.pop(0) if self.answers else []
        return NS(all=lambda: rows, scalars=lambda: NS(all=lambda: rows))

    def add(self, row):
        self.added.append(row)

    async def commit(self):
        pass


def _profile(*grants):
    return AccessProfile(provider_id=PROVIDER, name="p", groups=[], grants=list(grants))


def _grant(**kw):
    return {"module": "openvpn", "resource": "office", "role": None, "options": {}, **kw}


def test_grants_of_several_profiles():
    one = _profile(_grant(role="g1", options={"notify": False}), _grant(resource="lab"))
    two = _profile(_grant(role="g2", options={"notify": True}), _grant(module="other", resource="x"))
    out = asyncio.run(profiles._grants(Rows([(one, ANNA), (two, ANNA), (one, BOB)])))
    got = {(g.login, g.resource): g for g in out["openvpn"]}
    assert set(got) == {("anna", "office"), ("anna", "lab"), ("bob", "office"), ("bob", "lab")}
    assert got["anna", "office"].roles == {"g1", "g2"} and got["anna", "office"].options == {"notify": True}
    assert got["anna", "office"].ok and not got["bob", "office"].ok
    assert [g.resource for g in out["other"]] == ["x"]


def test_a_module_that_failed_is_said_on_the_profile(monkeypatch):
    """run_access_hooks gives None for it (madmind not answering)."""
    from core.modules.loader import module_loader
    p = _profile(_grant(), _grant(module="other", resource="x"))

    async def hooks(_s, _grants):
        return {"openvpn": None, "other": {"x": "x: full"}}
    monkeypatch.setattr(module_loader, "run_access_hooks", hooks)
    monkeypatch.setattr(profiles, "_pending", False)
    assert asyncio.run(profiles._give(Rows([], [p]))) is False
    assert "openvpn: accessi non aggiornati" in p.last_error and "x: full" in p.last_error
    assert profiles._pending is True


def test_forget():
    p = _profile(_grant(role="g1"), _grant(resource="lab"), _grant(module="other"))
    asyncio.run(profiles.forget(Rows([p]), "openvpn", "office", role="g1"))
    assert [g["role"] for g in p.grants] == [None, None, None] and len(p.grants) == 3
    asyncio.run(profiles.forget(Rows([p]), "openvpn", "office"))
    assert [(g["module"], g["resource"]) for g in p.grants] == [("openvpn", "lab"), ("other", "office")]
    asyncio.run(profiles.forget(Rows([p]), "openvpn"))
    assert [g["module"] for g in p.grants] == ["other"]


def test_only_what_is_offered(monkeypatch):
    async def resources(_s):
        return [{"module": "openvpn", "options": [{"id": "notify"}], "items": [
            {"id": "office", "name": "Office", "roles": [{"id": "g1"}], "unavailable": None},
            {"id": "old", "name": "Old", "roles": [], "unavailable": "why"}]}]
    monkeypatch.setattr(profiles, "resources", resources)

    def check(**kw):
        return asyncio.run(profiles._check_grants(None, [GrantWrite(**_grant(**kw))]))
    assert check(role="g1", options={"notify": True, "x": True}) == [_grant(role="g1", options={"notify": True})]
    for bad in ({"module": "x"}, {"resource": "x"}, {"resource": "old"}, {"role": "x"}):
        with pytest.raises(HTTPException) as e:
            check(**bad)
        assert e.value.status_code == 400


def test_profile_values():
    group = {"subject": str(uuid.uuid4()), "name": "VPN"}
    base = {"provider_id": str(PROVIDER), "name": "VPN", "groups": [group, group], "grants": [_grant()]}
    assert len(ProfileWrite(**base).groups) == 1
    for bad in ({"groups": []}, {"grants": []}, {"grants": [_grant(), _grant(role="g1")]}, {"name": " "},
                {"groups": [{"subject": "*)(cn=*"}]}):
        with pytest.raises(ValidationError):
            ProfileWrite(**{**base, **bad})


def test_client_names():
    taken = {"mrossi", "mrossi-2"}
    assert access.client_name("mrossi", taken) == "mrossi-3"
    assert access.client_name("M Rossi/../x", set()) == "M-Rossi-..-x"
    assert access.client_name("///", set()) == "utente"


def _client(name, account, **kw):
    return NS(id=uuid.uuid4(), name=name, account_id=account, revoked=False,
              **{"managed": False, "suspended": False, **kw})


def _run(monkeypatch, clients, grants, auth_mode="cert_password"):
    made = []

    async def new_client(_s, _i, name, account_id, **fields):
        c = _client(name, account_id, **fields)
        made.append(c)
        return c

    async def nothing(*_a):
        pass
    monkeypatch.setattr(access, "new_client", new_client)
    monkeypatch.setattr(access, "_sync_groups", nothing)
    monkeypatch.setattr(access.events, "system", lambda *a, **k: None)
    out = asyncio.run(access._sync_instance(Rows(clients), NS(id="office", name="Office", auth_mode=auth_mode), grants))
    return made, out


def _given(account, ok=True):
    return profiles.Grant(account_id=account, login="anna", email=None, ok=ok, resource="office")


def test_clients_follow_the_group(monkeypatch):
    anna, bob, carl = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    hand, left, own = _client("anna-pc", anna), _client("bob", bob, managed=True), _client("carl", carl)
    made, _ = _run(monkeypatch, [hand, left, own], [_given(anna)])
    assert not made and hand.managed and not hand.suspended
    assert left.suspended and left.managed
    assert not own.managed and not own.suspended  # by hand, in no profile
    _run(monkeypatch, [left], [_given(bob)])  # back in the group
    assert not left.suspended


def test_who_gets_a_client(monkeypatch):
    anna = uuid.uuid4()
    made, _ = _run(monkeypatch, [_client("anna", uuid.uuid4())], [_given(anna)])
    assert [c.name for c in made] == ["anna-2"] and made[0].managed
    revoked = _client("anna", anna)
    revoked.revoked = True
    assert _run(monkeypatch, [revoked], [_given(anna)])[0] == []  # a revocation stays
    assert _run(monkeypatch, [], [_given(anna, ok=False)])[0] == []
    made, (_, why) = _run(monkeypatch, [], [_given(anna)], auth_mode="cert")
    assert made == [] and why
