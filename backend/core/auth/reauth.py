"""
Confirmation of a sensitive action by the logged-in user: the password again,
and the 2FA code when the user has 2FA.

Used where a stolen session must not be enough: the reboot of the machine,
and the manager's support consent, connection mode and restore. Failures are
counted by the login rate limiter per user ("reauth:<id>"), so a stolen token
cannot be used to guess the password; a wrong code never logs the user out.
"""
import asyncio
from typing import Optional

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

from core.http import get_client_ip

from . import service
from .models import User
from .rate_limiter import login_rate_limiter
from .totp import check_totp, verify_backup_code


class Reauth(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    otp: Optional[str] = Field(default=None, max_length=20)


def _key(user: User) -> str:
    return f"reauth:{str(user.id)[:50]}"


async def require_reauth(session, request: Request, user: User, data: Reauth) -> None:
    """Raise 403 unless `data` confirms `user` (password, and the 2FA code if
    the user has 2FA). A code used here is consumed like at login."""
    key = _key(user)
    login_rate_limiter.begin_attempt(key)
    row = await session.get(User, user.id)
    ok = row is not None and await asyncio.to_thread(service.verify_password, data.password, row.hashed_password)
    if ok and row.totp_enabled:
        code = (data.otp or "").strip()
        ok = bool(code) and check_totp(row, service.decrypt_totp_secret(row.totp_secret), code)
        if not ok and code:
            ok, codes = await asyncio.to_thread(verify_backup_code, row.backup_codes or "[]", code)
            if ok:
                row.backup_codes = codes
        session.add(row)
    if not ok:
        await login_rate_limiter.record_failure(session, key)
        await session.commit()
        from core.events import service as events
        events.user("auth.reauth_failed", f"sensitive action not confirmed by {user.username}",
                    level="warning", actor=user.username, client_ip=get_client_ip(request))
        detail = "Password o codice 2FA non corretti" if row is not None and row.totp_enabled \
            else "Password non corretta"
        raise HTTPException(403, detail)
    await login_rate_limiter.record_success(session, key)
    await session.commit()
