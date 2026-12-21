"""Confirmation of a sensitive action (reboot, manager consent, mode, restore):
password, and the 2FA code when the user has 2FA (2.42.0)."""
import asyncio
import time
import uuid
from types import SimpleNamespace

import pyotp
import pytest
from fastapi import HTTPException

from core.auth import reauth, service
from core.auth.rate_limiter import login_rate_limiter


class FakeSession:
    def __init__(self, user):
        self.user = user
        self.commits = 0

    async def get(self, _model, _id):
        return self.user

    def add(self, _row):
        pass

    async def commit(self):
        self.commits += 1


def user(totp_secret=None):
    return SimpleNamespace(
        id=uuid.uuid4(), username="ann", hashed_password=service.get_password_hash("correct horse battery"),
        totp_enabled=totp_secret is not None,
        totp_secret=service.encrypt_totp_secret(totp_secret) if totp_secret else None,
        totp_last_step=None, backup_codes="[]")


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    seen = {"failures": [], "successes": []}

    async def failure(_session, *keys):
        seen["failures"].extend(keys)

    async def success(_session, *keys):
        seen["successes"].extend(keys)
    monkeypatch.setattr(login_rate_limiter, "record_failure", failure)
    monkeypatch.setattr(login_rate_limiter, "record_success", success)
    from core.events import service as events
    monkeypatch.setattr(events, "user", lambda *a, **k: None)
    monkeypatch.setattr(reauth, "get_client_ip", lambda _r: "192.0.2.1")
    return seen


def run(u, password, otp=None):
    return asyncio.run(reauth.require_reauth(FakeSession(u), None, u, reauth.Reauth(password=password, otp=otp)))


def fresh_code(secret):
    """A code with at least 5 s left: the check comes after a bcrypt hash, and
    a code of the step before is refused (valid_window=0)."""
    left = 30 - time.time() % 30
    if left < 5:
        time.sleep(left + 0.1)
    return pyotp.TOTP(secret).now()


def test_password(quiet):
    u = user()
    run(u, "correct horse battery")
    with pytest.raises(HTTPException) as e:
        run(u, "wrong")
    assert e.value.status_code == 403
    assert quiet["failures"] == [f"reauth:{u.id}"]


def test_2fa_code_required_and_not_replayed():
    secret = pyotp.random_base32()
    u = user(secret)
    with pytest.raises(HTTPException):
        run(u, "correct horse battery")                  # no code
    code = fresh_code(secret)
    run(u, "correct horse battery", code)
    with pytest.raises(HTTPException):
        run(u, "correct horse battery", code)            # the same code again
    with pytest.raises(HTTPException):
        run(u, "wrong", pyotp.TOTP(secret).now())        # a good code does not save a wrong password
