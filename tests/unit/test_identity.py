"""People and directories (2.57.0): who may sign in, what a renewal checks,
closing sessions, the panel login of a directory user."""
import asyncio
import uuid
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from pydantic import ValidationError

from core.auth import service as auth
from core.auth.rate_limiter import login_rate_limiter
from core.identity import api, service
from core.identity.ldap_client import DirectoryError, Person, Refused
from core.identity.models import IdentityAccount, IdentityLogin, IdentityProvider, ProviderWrite
from core.identity.router import _password_for
from core.timeutil import utcnow

GUID = "6f9619ff-8b86-d011-b42d-00c04fc964ff"


class Session:
    """Rows by id; no database."""

    def __init__(self, *rows):
        self.rows = {r.id: r for r in rows}

    async def get(self, _model, key):
        return self.rows.get(key)

    def add(self, row):
        self.rows[row.key if isinstance(row, IdentityLogin) else row.id] = row

    async def commit(self):
        pass

    async def execute(self, _q):
        pass

    async def refresh(self, _row, _names=None):
        pass


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    async def nothing(*_a, **_k):
        pass
    monkeypatch.setattr(login_rate_limiter, "record_failure", nothing)
    login_rate_limiter._records.clear()

    async def success(_session, *keys):
        for k in keys:
            login_rate_limiter._records.pop(k, None)
    monkeypatch.setattr(login_rate_limiter, "record_success", success)
    from core.events import service as events
    monkeypatch.setattr(events, "emit", lambda *a, **k: None)
    closed = []

    async def close(_session, accounts, why, after=0):
        for a in accounts:
            a.password_ok_at = None
            closed.append((a.login, why))
        return True
    monkeypatch.setattr(service, "close_sessions", close)
    return closed


@pytest.fixture
def directory(monkeypatch):
    """What the domain controller answers: an exception, or the person."""
    answer = {"value": Person(GUID, "mrossi", "mrossi@acme.test", "Mario Rossi", None, "ok"), "calls": 0}

    def with_directory(_cfg, _fn):
        answer["calls"] += 1
        if isinstance(answer["value"], Exception):
            raise answer["value"]
        return answer["value"]
    monkeypatch.setattr(service.ldap_client, "with_directory", with_directory)
    return answer


def ad(**kw):
    p = IdentityProvider(name="ACME", domain="acme.test", servers=["dc1.acme.test"], bind_user="svc", last_ok=utcnow())
    a = IdentityAccount(provider_id=p.id, subject=GUID, login="mrossi", upn="mrossi@acme.test",
                        **{"password_ok_at": utcnow(), **kw})
    return p, a


def verify(session, account, password="x", use="vpn"):
    return asyncio.run(api.verify_password(session, account.id, password, use=use)).code


def test_names():
    _, a = ad()
    for typed in ("mrossi", "MRossi", "ACME\\mrossi", "mrossi@acme.test", " mrossi "):
        assert api.matches(a, typed), typed
    for typed in ("", "mrossi@other.test", "ACME\\", "rossi", "mrossi\\bob"):
        assert not api.matches(a, typed), typed
    local = IdentityAccount(subject="anna", login="anna")
    assert api.matches(local, "Anna") and not api.matches(local, "ACME\\anna")


def test_directory_password(directory, quiet):
    p, a = ad(password_ok_at=None)
    s = Session(p, a)
    assert verify(s, a) == "ok"
    assert a.password_ok_at and a.display_name == "Mario Rossi"
    directory["value"] = Refused("credentials")
    assert verify(s, a, "wrong") == "credentials"
    assert quiet == []
    # known disabled at the login: its other sessions go now
    directory["value"] = Refused("disabled")
    assert verify(s, a) == "disabled"
    assert a.directory_state == "disabled" and quiet == [("mrossi", "disabled")]


def test_directory_not_answering_is_temporary_and_not_a_wrong_password(directory):
    p, a = ad()
    s = Session(p, a)
    directory["value"] = DirectoryError("unreachable", "dc1: off")
    for _ in range(20):
        assert verify(s, a) == "unreachable"
    assert api.Verdict("unreachable").temporary and a.directory_state == "ok"
    assert p.last_error.startswith("unreachable")


def test_guesses_stop_here_not_in_the_domain(directory):
    p, a = ad()
    s = Session(p, a)
    directory["value"] = Refused("credentials")
    codes = [verify(s, a, f"guess{i}") for i in range(10)]
    assert codes[:5] == ["credentials"] * 5 and set(codes[5:]) == {"limited"}
    assert directory["calls"] == 5


def test_blocked_here_never_asks_the_directory(directory):
    p, a = ad(enabled=False)
    assert verify(Session(p, a), a) == "blocked"
    p, a = ad()
    p.enabled = False
    assert verify(Session(p, a), a) == "provider_off"
    assert verify(Session(a), a) == "provider_off"
    assert directory["calls"] == 0


def test_local_password():
    a = IdentityAccount(subject="anna", login="anna", password_hash=auth.get_password_hash("Correct-horse-1"))
    s = Session(a)
    assert verify(s, a, "Correct-horse-1") == "ok" and verify(s, a, "nope") == "credentials"
    a.enabled = False
    assert verify(s, a, "Correct-horse-1") == "blocked"
    assert verify(s, a, "nope") == "credentials"  # does not tell it is blocked
    nobody = IdentityAccount(subject="b", login="b")
    assert verify(Session(nobody), nobody, "") == "credentials"


def test_renewal():
    def valid(p, a):
        s = Session(p, a)
        s.add(IdentityLogin(key="k", account_id=a.id))
        return asyncio.run(api.still_valid(s, a.id, "k")).code
    p, a = ad()
    assert valid(p, a) == "ok"
    p.last_ok = utcnow() - service.GRACE + timedelta(minutes=5)
    assert valid(p, a) == "ok"  # away, within the grace period
    p.last_ok = utcnow() - service.GRACE - timedelta(minutes=5)
    assert valid(p, a) == "unreachable"
    for change, code in (({"enabled": False}, "blocked"), ({"directory_state": "missing"}, "missing"),
                         ({"password_ok_at": None}, "credentials")):
        p, a = ad(**change)
        assert valid(p, a) == code
    assert asyncio.run(api.still_valid(Session(), uuid.uuid4(), "k")).code == "missing"


def test_a_new_login_does_not_bring_older_tokens_back(directory):
    p, a = ad(password_ok_at=None)
    s = Session(p, a)

    def valid(key):
        return asyncio.run(api.still_valid(s, a.id, key)).code

    def login(key):
        return asyncio.run(api.verify_password(s, a.id, "x", use="vpn", login_key=key)).code
    assert login("laptop") == "ok" and valid("laptop") == "ok"
    # what close_sessions does
    del s.rows["laptop"]
    a.password_ok_at = None
    assert login("phone") == "ok"
    assert valid("phone") == "ok" and valid("laptop") == valid("") == "credentials"
    s.add(IdentityLogin(key="other", account_id=uuid.uuid4()))
    assert valid("other") == "credentials"
    directory["value"] = Refused("credentials")
    login("wrong")
    assert "wrong" not in s.rows


def test_closing_sessions_forgets_the_logins(monkeypatch):
    monkeypatch.undo()  # the real close_sessions
    from core.events import service as events
    monkeypatch.setattr(events, "emit", lambda *a, **k: None)
    _, a = ad()
    asked = []

    class Db(Session):
        async def execute(self, q):
            asked.append(str(q))
            return NS(scalars=lambda: NS(all=lambda: []))
    assert asyncio.run(service.close_sessions(Db(a), [a], "why")) is True
    assert any(q.startswith("DELETE FROM identity_login") for q in asked) and a.password_ok_at is None


def test_no_connection_held_while_the_directory_answers(monkeypatch):
    """The transaction ends before the call: the pool is smaller than the logins at once."""
    p, _ = ad()
    order = []

    class Db(Session):
        async def commit(self):
            order.append("commit")
    monkeypatch.setattr(service.ldap_client, "with_directory", lambda *_a: order.append("directory"))
    asyncio.run(service.ask(Db(p), p, None))
    assert order[:2] == ["commit", "directory"]


def test_checks_go_on_when_a_module_is_in_trouble(monkeypatch):
    from core import database
    from core.identity import access
    checked, ids = [], [uuid.uuid4(), uuid.uuid4()]

    class Db:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            pass

        async def execute(self, _q):
            return NS(scalars=lambda: NS(all=lambda: ids))

        async def get(self, _model, key):
            return NS(id=key)

    async def broken(*_a):
        raise RuntimeError("module")

    async def check(_s, provider):
        checked.append(provider.id)

    async def stop(_seconds):
        raise asyncio.CancelledError
    monkeypatch.setattr(database, "async_session_maker", Db)
    monkeypatch.setattr(service, "close_pending", broken)
    monkeypatch.setattr(access, "retry", broken)
    monkeypatch.setattr(access, "sync", broken)
    monkeypatch.setattr(service, "check", check)
    monkeypatch.setattr(service, "asyncio", NS(sleep=stop, CancelledError=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(service.run_checks())
    assert checked == ids


def test_restore_moves_a_person_to_the_user_of_the_archive():
    from core.auth.models import User
    from core.backup.service import _free_directory_people
    person, other = uuid.uuid4(), uuid.uuid4()
    now = User(username="mario", hashed_password="!", identity_account_id=person)
    same = User(username="anna", hashed_password="!", identity_account_id=other)

    class Db(Session):
        async def execute(self, _q):
            return NS(scalars=lambda: NS(all=lambda: [now, same]))

        async def flush(self):
            pass
    asyncio.run(_free_directory_people(Db(), [
        {"username": "mrossi", "identity_account_id": str(person)},
        {"username": "anna", "identity_account_id": str(other)}, {"username": "admin"}]))
    assert now.identity_account_id is None and not now.is_active and now.tokens_valid_after
    assert same.identity_account_id == other and same.is_active


def test_refresh_closes_once():
    _, a = ad()
    gone = Person(GUID, "mrossi", None, "Mario", None, "disabled")
    assert service.refresh(a, gone) is True
    assert service.refresh(a, gone) is False  # already closed
    assert service.refresh(a, Person(GUID, "m.rossi", None, "Mario", None, "ok")) is False
    assert a.login == "m.rossi" and a.directory_state == "ok"
    assert service.refresh(a, None) is True and a.directory_state == "missing"


def provider(**kw):
    return ProviderWrite(**{**dict(name="ACME", domain="ACME.test.", servers=["DC1.acme.test"], bind_user="svc"), **kw})


def test_provider_values():
    assert provider(user_base=" OU=Rome,DC=acme,DC=test ", group_base="").user_base == "OU=Rome,DC=acme,DC=test"
    p = provider()
    assert p.domain == "acme.test" and p.servers == ["dc1.acme.test"] and p.tls == "ldaps"
    for bad in ({"servers": []}, {"servers": ["dc1/../x"]}, {"domain": "a b"}, {"tls": "none"}, {"name": " "},
                {"ca_pem": "not a certificate"}, {"dns_server": "dns.acme.test"}, {"bind_user": "a\nb"},
                {"user_base": "Rome"}, {"group_base": "OU=a\nb,DC=acme"}):
        with pytest.raises(ValidationError):
            provider(**bad)


def test_stored_password_only_goes_where_it_was_saved_for():
    from fastapi import HTTPException
    stored = IdentityProvider(name="ACME", domain="acme.test", servers=["dc1.acme.test", "dc2.acme.test"],
                              tls="ldaps", bind_user="svc", bind_password="sealed")
    _password_for(provider(name="New name", user_base="OU=Rome,DC=acme,DC=test"), stored)
    _password_for(provider(servers=["evil.test"], bind_password="typed"), stored)
    for change in ({"servers": ["evil.test"]}, {"dns_server": "192.0.2.9"}, {"tls": "starttls"},
                   {"bind_user": "other"}):
        with pytest.raises(HTTPException):
            _password_for(provider(**change), stored)
    with pytest.raises(HTTPException):
        _password_for(provider(), None)


def test_backup_rows_come_back_with_their_types():
    """As the archive has them: JSON text. A date left as text breaks the restore."""
    import json

    from core.backup.service import _identity_row
    p = IdentityProvider(name="ACME", domain="acme.test", servers=["dc1.acme.test"], bind_user="svc", last_ok=utcnow())
    a = IdentityAccount(provider_id=p.id, subject=GUID, login="mrossi", last_login=utcnow())
    for row in (p, a):
        archived = json.loads(json.dumps(row.model_dump(mode="json")))
        assert _identity_row(type(row), {**archived, "from_a_later_version": 1}) == row.model_dump()


# --- Panel ---------------------------------------------------------------------------

def panel_user(**kw):
    base = dict(id=uuid.uuid4(), username="mrossi", hashed_password=auth.NO_PASSWORD, identity_account_id=uuid.uuid4(),
                must_change_password=True, password_expires_at=utcnow() - timedelta(days=1))
    return NS(**{**base, **kw})


def test_directory_user_password_is_the_directorys(monkeypatch):
    seen = []

    async def verify_password(_s, account_id, password, use=None):
        seen.append(account_id)
        return api.Verdict("ok" if password == "right" else "credentials")
    monkeypatch.setattr(api, "verify_password", verify_password)
    u = panel_user()
    assert asyncio.run(auth.check_password(None, u, "right")) is True
    assert asyncio.run(auth.check_password(None, u, "wrong")) is False
    assert asyncio.run(auth.check_password(None, u, auth.NO_PASSWORD)) is False
    assert seen == [u.identity_account_id] * 3
    # its expiry is the directory's business
    assert auth.password_change_required(u) is False
    local = panel_user(identity_account_id=None, hashed_password=auth.get_password_hash("Correct-horse-1"))
    assert auth.password_change_required(local) is True
    assert asyncio.run(auth.check_password(None, local, "Correct-horse-1")) is True and len(seen) == 3


def test_no_password_matches_the_placeholder():
    for p in ("", "!", auth.NO_PASSWORD):
        assert auth.verify_password(p, auth.NO_PASSWORD) is False


def test_every_password_check_goes_through_check_password():
    """A bare verify_password on a user would refuse (or skip) the directory."""
    import re
    from pathlib import Path
    root = Path(auth.__file__).parent
    for name in ("router.py", "reauth.py"):
        text = (root / name).read_text(encoding="utf-8")
        calls = re.findall(r"verify_password\(.*", text)
        # the only one left compares a new password with the old one of a local user
        assert all("data.new_password" in c for c in calls), (name, calls)
