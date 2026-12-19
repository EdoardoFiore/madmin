"""Regressions for the security audit run-1 auth findings (2.55.x):

- Lead 3:  a manager support account must not manage users.
- Lead 15: the self-service /me password/TOTP checks are rate limited.
- Lead 21: a pending (password-change / 2FA) token is bound to the signed
           user_id, not the mutable username, so it cannot take over a new
           account that reused the username.
"""
import asyncio
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.auth import router, service
from core.auth.models import UserCreate, UserUpdate
from core.auth.rate_limiter import login_rate_limiter
from core.auth.router import (
    ChangePasswordRequest,
    PasswordChangePendingRequest,
    TwoFactorVerifyRequest,
)


class FakeSession:
    def __init__(self, user=None):
        self.user = user
        self.commits = 0

    async def get(self, _model, _id):
        return self.user

    async def commit(self):
        self.commits += 1

    def add(self, _row):
        pass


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
    # a clean limiter state per test
    login_rate_limiter._records.clear()
    return seen


# ---------------------------------------------------------------- lead 3

def _support_actor():
    return SimpleNamespace(id=uuid.uuid4(), username="mgr-support",
                           is_superuser=True, is_manager_support=True)


def test_support_account_cannot_create_user():
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.create_user(
            UserCreate(username="probe", password="Aa1!aaaaaaaaa", is_superuser=True),
            current_user=_support_actor(), session=FakeSession()))
    assert e.value.status_code == 403


def test_support_account_cannot_update_user():
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.update_user(
            "victim", UserUpdate(password="Aa1!aaaaaaaaa"),
            current_user=_support_actor(), session=FakeSession()))
    assert e.value.status_code == 403


def test_support_account_cannot_delete_user():
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.delete_user(
            "victim", current_user=_support_actor(), session=FakeSession()))
    assert e.value.status_code == 403


def test_support_account_cannot_reset_2fa():
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.disable_user_2fa(
            "victim", current_user=_support_actor(), session=FakeSession()))
    assert e.value.status_code == 403


def test_ordinary_superuser_passes_refuse_helper():
    # an ordinary (non-support) superuser must not be blocked by the helper
    router._refuse_manager_support(SimpleNamespace(is_superuser=True, is_manager_support=False))


# ---------------------------------------------------------------- lead 15

def _me_user():
    return SimpleNamespace(
        id=uuid.uuid4(), username="ann",
        hashed_password=service.get_password_hash("correct horse battery"),
        totp_enabled=False, totp_secret=None)


def test_me_password_wrong_is_throttled(quiet):
    u = _me_user()
    # a wrong current password records a failure under the per-user reauth key
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.change_own_password(
            ChangePasswordRequest(current_password="wrong", new_password="Xx1!xxxxxxxxx"),
            current_user=u, session=FakeSession(u)))
    assert e.value.status_code == 400
    assert any(k == router._reauth_key(u) for k in quiet["failures"])


def test_me_password_blocks_after_threshold(quiet):
    u = _me_user()
    key = router._reauth_key(u)
    # drive begin_attempt past the lockout threshold
    for _ in range(20):
        try:
            login_rate_limiter.begin_attempt(key)
        except HTTPException:
            break
    with pytest.raises(HTTPException) as e:
        asyncio.run(router.change_own_password(
            ChangePasswordRequest(current_password="wrong", new_password="Xx1!xxxxxxxxx"),
            current_user=u, session=FakeSession(u)))
    assert e.value.status_code == 429


# ---------------------------------------------------------------- lead 21

def _pending_token(sub, user_id):
    return service.create_access_token(
        {"sub": sub, "user_id": str(user_id), "pwd_change_pending": True},
        timedelta(minutes=15))


def test_pending_token_rejected_when_account_gone(monkeypatch):
    # token minted for account A; A deleted, a new 'bob' now owns the name.
    # resolving by user_id must find nothing and refuse.
    gone_id = uuid.uuid4()
    token = _pending_token("bob", gone_id)

    async def no_user(_session, _uid):
        return None
    monkeypatch.setattr(service, "get_user_by_id", no_user)

    with pytest.raises(HTTPException) as e:
        asyncio.run(router.complete_password_change(
            PasswordChangePendingRequest(new_password="Xx1!xxxxxxxxx"),
            token=token, session=FakeSession()))
    assert e.value.status_code == 401


def test_pending_token_rejected_on_username_mismatch(monkeypatch):
    uid = uuid.uuid4()
    token = _pending_token("bob", uid)

    async def renamed(_session, _uid):
        return SimpleNamespace(id=uid, username="carol", is_active=True,
                               tokens_valid_after=None, must_change_password=True,
                               password_expires_at=None)
    monkeypatch.setattr(service, "get_user_by_id", renamed)

    with pytest.raises(HTTPException) as e:
        asyncio.run(router.complete_password_change(
            PasswordChangePendingRequest(new_password="Xx1!xxxxxxxxx"),
            token=token, session=FakeSession()))
    assert e.value.status_code == 401


def test_pending_token_requires_pending_change(monkeypatch):
    uid = uuid.uuid4()
    token = _pending_token("bob", uid)

    async def no_pending(_session, _uid):
        return SimpleNamespace(id=uid, username="bob", is_active=True,
                               tokens_valid_after=None, must_change_password=False,
                               password_expires_at=None)
    monkeypatch.setattr(service, "get_user_by_id", no_pending)

    with pytest.raises(HTTPException) as e:
        asyncio.run(router.complete_password_change(
            PasswordChangePendingRequest(new_password="Xx1!xxxxxxxxx"),
            token=token, session=FakeSession()))
    assert e.value.status_code == 401
