"""
One-time codes (TOTP) of people, for the services that ask for them.

Separate from the panel's 2FA, which belongs to the panel user. The secret is
made when it is first shown (`enrolment`: a service's page for that person) or
by an administrator (`renew`), and can be shown again until the first login
with it: from then on only a new one can be made. Kept encrypted; one that
this machine cannot read (a backup from another one) counts as none.
"""
import hmac
import re
import time
import uuid
from typing import Optional

import pyotp
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import totp
from core.concurrency import resource_lock
from core.secrets import decrypt_setting, encrypt_setting

from .models import IdentityAccount

STEP = 30


def _lock(account_id: uuid.UUID):
    return resource_lock(f"identity:totp:{account_id}")


def secret_of(account: IdentityAccount) -> Optional[str]:
    return decrypt_setting(account.totp_secret) or None


def state(account: IdentityAccount) -> str:
    """none | pending (made, never used) | on"""
    if not secret_of(account):
        return "none"
    return "on" if account.totp_confirmed else "pending"


def match(account: IdentityAccount, code: str) -> Optional[int]:
    """The time step a code belongs to, None when it is wrong or used already.
    One step before and after are accepted: the code travels with the password,
    and phones are not always on time."""
    secret, code = secret_of(account), re.sub(r"\s", "", code or "")
    if not secret or not re.fullmatch(r"[0-9]{6}", code):
        return None
    now, found = int(time.time()) // STEP, None
    otp = pyotp.TOTP(secret)
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(otp.generate_otp(step), code):
            found = step
    if found is None or (account.totp_last_step is not None and found <= account.totp_last_step):
        return None
    return found


async def consume(session: AsyncSession, account: IdentityAccount, step: int) -> bool:
    """Use up a code: False when another login did it meanwhile. Commits."""
    async with _lock(account.id):
        await session.refresh(account, ["totp_last_step", "totp_secret"])
        if not account.totp_secret or (account.totp_last_step is not None and step <= account.totp_last_step):
            return False
        account.totp_last_step, account.totp_confirmed = step, True
        session.add(account)
        await session.commit()
    return True


def _shown(account: IdentityAccount, secret: str) -> dict:
    uri = totp.get_provisioning_uri(secret, account.upn or account.login, issuer="VPN")
    return {"secret": secret, "qr": totp.generate_qr_base64(uri)}


async def enrolment(session: AsyncSession, account_id: uuid.UUID) -> Optional[dict]:
    """{"secret", "qr"} to set up the app, made now if there is none. None once
    a login has used it: whoever finds an old link does not get it. Commits."""
    async with _lock(account_id):
        account = await session.get(IdentityAccount, account_id, populate_existing=True)
        if account is None or state(account) == "on":
            return None
        return _shown(account, secret_of(account) or await _new(session, account))


async def renew(session: AsyncSession, account: IdentityAccount) -> dict:
    """A new secret in place of the old one. Commits."""
    async with _lock(account.id):
        return _shown(account, await _new(session, account))


async def _new(session: AsyncSession, account: IdentityAccount) -> str:
    secret = totp.generate_totp_secret()
    account.totp_secret, account.totp_confirmed, account.totp_last_step = encrypt_setting(secret), False, None
    session.add(account)
    await session.commit()
    return secret


async def remove(session: AsyncSession, account: IdentityAccount) -> None:
    async with _lock(account.id):
        account.totp_secret, account.totp_confirmed, account.totp_last_step = None, False, None
        session.add(account)
        await session.commit()
