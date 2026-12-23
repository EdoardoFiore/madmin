"""One-time codes of people (2.59.0): checked before the directory is asked,
used once, shown until the first login with them."""
import asyncio
import time
import uuid

import pyotp
import pytest

from core.identity import api, totp
from core.secrets import decrypt_setting, encrypt_setting
from test_identity import Session, directory, quiet  # noqa: F401
from core.identity.models import IdentityAccount, IdentityProvider
from core.timeutil import utcnow

SECRET = "JBSWY3DPEHPK3PXP"


class Store(Session):
    async def get(self, _model, key, **_kw):
        return self.rows.get(key)


@pytest.fixture
def person():
    p = IdentityProvider(name="ACME", domain="acme.test", servers=["dc1.acme.test"], bind_user="svc", last_ok=utcnow())
    a = IdentityAccount(provider_id=p.id, subject="6f9619ff-8b86-d011-b42d-00c04fc964ff", login="mrossi",
                        totp_secret=encrypt_setting(SECRET))
    return a, Store(p, a)


def code(offset=0):
    return pyotp.TOTP(SECRET).generate_otp(int(time.time()) // 30 + offset)


def login(person, typed, password="right"):
    a, session = person
    return asyncio.run(api.verify_password(session, a.id, password, use="vpn", second_factor=True, code=typed)).code


def test_a_wrong_code_never_reaches_the_directory(person, directory):  # noqa: F811
    assert login(person, "") == "code_missing"
    assert login(person, "12345") == login(person, "abcdef") == login(person, code(5)) == "code"
    assert directory["calls"] == 0
    person[0].totp_secret = None
    assert login(person, code()) == "code_not_set_up" and directory["calls"] == 0


def test_a_code_works_once(person, directory):  # noqa: F811
    a, _ = person
    now = code()
    assert login(person, now) == "ok" and a.totp_confirmed and totp.state(a) == "on"
    assert login(person, now) == "code"
    assert login(person, code(-1)) == "code"  # older than the last one used


def test_a_wrong_password_does_not_use_the_code(person, directory):  # noqa: F811
    from core.identity.ldap_client import Refused
    a, _ = person
    good, directory["value"] = directory["value"], Refused("credentials")
    assert login(person, code()) == "credentials" and a.totp_last_step is None and not a.totp_confirmed
    directory["value"] = good
    assert login(person, code()) == "ok"


def test_two_logins_with_the_same_code(person):
    a, session = person
    step = totp.match(a, code())

    async def both():
        return await asyncio.gather(totp.consume(session, a, step), totp.consume(session, a, step))
    assert sorted(asyncio.run(both())) == [False, True]


def test_shown_until_used(person):
    a, session = person
    assert asyncio.run(totp.enrolment(session, a.id))["secret"] == SECRET
    a.totp_confirmed = True
    assert asyncio.run(totp.enrolment(session, a.id)) is None
    new = asyncio.run(totp.renew(session, a))["secret"]
    assert new != SECRET and decrypt_setting(a.totp_secret) == new and a.totp_secret != new
    assert totp.state(a) == "pending"
    a.totp_confirmed, a.totp_secret = True, "gAAAAAnot-of-this-machine"
    assert totp.state(a) == "none"  # refused at the login, set up again
    assert asyncio.run(totp.enrolment(session, a.id))["secret"] and not a.totp_confirmed
    assert asyncio.run(totp.enrolment(session, uuid.uuid4())) is None
