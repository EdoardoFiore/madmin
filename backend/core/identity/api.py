"""
What modules (and the panel login) may ask about people.

    verify_password   the password typed at a login
    still_valid       no password: a renewal, a session already open
    matches           whether a typed user name is this account's
    sources, search_users, search_groups, import_accounts, list_accounts
                      the directory picker, behind the module's own permission

    totp_ready, totp_enrolment
                      one-time codes: whether a login has used them, what to
                      show to set them up

    granted, users_of, forget, give_soon
                      access profiles: whether one gives this, which ones do,
                      something was deleted, tell the module again

A module reacts to accounts that stop being valid with `identity_hook` in its
manifest: `async def run(session, account_ids)` closes their sessions and
raises when it could not. What profiles give it follows with
`identity_access_hook` (access.py).
"""
import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import List, Optional

from fastapi import HTTPException
from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.timeutil import utcnow

from . import service, totp
from .access import Grant, forget, give_soon, granted, users_of
from .ldap_client import DirectoryError, Refused
from .models import AccountRead, IdentityAccount, IdentityLogin, IdentityProvider, ImportRequest, SourceRead

logger = logging.getLogger(__name__)

__all__ = ["IdentityAccount", "Verdict", "MESSAGES", "matches", "verify_password", "still_valid", "sources",
           "search_users", "search_groups", "import_accounts", "list_accounts", "Grant",
           "granted", "users_of", "forget", "give_soon", "totp_ready", "totp_enrolment"]

# Told to who is signing in (English, plain ASCII: VPN clients show it as it is)
MESSAGES = {
    "credentials": "wrong user name or password",
    # (the same for a wrong password when a code is asked: it does not say which)
    "code": "wrong user name, password or code",
    "code_missing": "one-time code required: download the profile again",
    "code_not_set_up": "one-time codes not set up: ask for the download link",
    "blocked": "account disabled",
    "disabled": "account disabled",
    "expired": "account expired",
    "missing": "account disabled",
    "provider_off": "account disabled",
    "password_expired": "password expired: change it and try again",
    "must_change": "password must be changed first",
    "locked": "account locked in the directory: try later",
    "limited": "too many attempts: try later",
    "unreachable": "authentication service not available",
}
# Not about the person: worth trying again with the same password
TEMPORARY = ("unreachable", "limited")
# Logins are forgotten after this: longer than any token lives (OpenVPN: 12 hours)
LOGIN_KEPT = timedelta(hours=24)


@dataclass(frozen=True)
class Verdict:
    code: str = "ok"

    @property
    def ok(self) -> bool:
        return self.code == "ok"

    @property
    def temporary(self) -> bool:
        return self.code in TEMPORARY

    @property
    def message(self) -> str:
        return MESSAGES.get(self.code, "refused")


def matches(account: IdentityAccount, typed: str) -> bool:
    """`mrossi`, `ACME\\mrossi` or `mrossi@acme.local`, whatever the case."""
    typed = (typed or "").strip().casefold()
    if not typed:
        return False
    if account.upn and typed == account.upn.casefold():
        return True
    login = account.login.casefold()
    if typed == login:
        return True
    # local names have no domain
    return account.provider_id is not None and typed.rsplit("\\", 1)[-1] == login


async def verify_password(session: AsyncSession, account_id: uuid.UUID, password: str,
                          use: Optional[str] = None, second_factor: bool = False,
                          code: Optional[str] = None, login_key: Optional[str] = None) -> Verdict:
    """The account's password, and that it may sign in. `second_factor`: also
    the one-time code, looked at first, so that with a wrong one the directory
    is not asked and no attempt is spent in the domain. `use` names who asks
    and counts the failures under MADMIN's own login limits, so guessing here
    does not lock the account in the domain; without it the caller does.
    `login_key`: this login gives a token, checked later with the same key
    (`still_valid`). Commits."""
    from core.auth.rate_limiter import login_rate_limiter

    account = await session.get(IdentityAccount, account_id)
    if account is None:
        return Verdict("missing")
    if second_factor and totp.state(account) == "none":
        return Verdict("code_not_set_up")
    if second_factor and not code:
        return Verdict("code_missing")
    key = f"{use}:{account.id}"[:64] if use else None
    if key:
        try:
            login_rate_limiter.begin_attempt(key)
        except HTTPException:
            return Verdict("limited")
    step = totp.match(account, code) if second_factor else None
    if second_factor and step is None:
        verdict = Verdict("code")
    else:
        verdict = await _verify(session, account, password)
        if verdict.ok and second_factor and not await totp.consume(session, account, step):
            verdict = Verdict("code")
    if key and verdict.code in ("ok", "unreachable"):
        await login_rate_limiter.record_success(session, key)
    elif key:
        await login_rate_limiter.record_failure(session, key)
    if verdict.ok:
        account.password_ok_at = account.last_login = utcnow()
        session.add(account)
        if login_key:
            await _remember(session, account.id, login_key)
    await session.commit()
    return verdict


async def _remember(session: AsyncSession, account_id: uuid.UUID, key: str) -> None:
    await session.execute(delete(IdentityLogin).where(
        (IdentityLogin.key == key) | (IdentityLogin.created_at < utcnow() - LOGIN_KEPT)))
    session.add(IdentityLogin(key=key, account_id=account_id))


async def _verify(session: AsyncSession, account: IdentityAccount, password: str) -> Verdict:
    from core.auth import service as auth

    if account.provider_id is None:
        good = await asyncio.to_thread(auth.verify_password, password, account.password_hash or "")
        if not good:
            return Verdict("credentials")
        return Verdict("ok" if account.enabled else "blocked")
    provider = await service.provider_of(session, account)
    if not account.enabled:
        return Verdict("blocked")
    if provider is None or not provider.enabled:
        return Verdict("provider_off")
    subject = account.subject
    try:
        person = await service.ask(session, provider, lambda d: d.check_password(subject, password))
    except DirectoryError:
        return Verdict("unreachable")
    except Refused as e:
        if e.code in ("missing", "disabled", "expired"):
            # known now rather than at the next check
            gone, account.directory_state = account.directory_state == "ok", e.code
            session.add(account)
            await session.commit()
            if gone:
                await service.close_sessions(session, [account], e.code, after=8)
        return Verdict(e.code)
    service.refresh(account, person)
    session.add(account)
    # blocked while the directory was answering
    await session.refresh(account, ["enabled"])
    return Verdict("ok" if account.enabled else "blocked")


async def still_valid(session: AsyncSession, account_id: uuid.UUID, login_key: str) -> Verdict:
    """Whether an account may keep what the login with this key opened. Does not
    ask the directory: the checks keep the state at most some minutes old."""
    account = await session.get(IdentityAccount, account_id)
    if account is None:
        return Verdict("missing")
    state = service.state_of(account, await service.provider_of(session, account))
    if state == "ok":
        login = await session.get(IdentityLogin, login_key)
        if account.password_ok_at is None or login is None or login.account_id != account.id:
            state = "credentials"  # its sessions were closed: the password again
    return Verdict(state)


def totp_ready(account: IdentityAccount) -> bool:
    return totp.state(account) == "on"


async def totp_enrolment(session: AsyncSession, account_id: uuid.UUID) -> Optional[dict]:
    """{"secret", "qr": base64 PNG} for this person's authenticator app, or
    None when it is in use already. Only for a page reserved to them."""
    return await totp.enrolment(session, account_id)


# --- Directory picker ----------------------------------------------------------------

async def sources(session: AsyncSession) -> List[SourceRead]:
    rows = (await session.execute(select(IdentityProvider).order_by(IdentityProvider.name))).scalars().all()
    return [SourceRead(id=p.id, name=p.name, domain=p.domain, enabled=p.enabled, last_error=p.last_error)
            for p in rows]


async def _provider(session: AsyncSession, provider_id: uuid.UUID) -> IdentityProvider:
    p = await session.get(IdentityProvider, provider_id)
    if p is None:
        raise HTTPException(404, "Directory non trovata")
    if not p.enabled:
        raise HTTPException(409, "Directory disattivata")
    return p


async def _ask(session: AsyncSession, provider_id: uuid.UUID, fn):
    provider = await _provider(session, provider_id)
    try:
        return await service.ask(session, provider, fn)
    except DirectoryError as e:
        raise HTTPException(502, f"La directory non risponde: {e}")


async def search_users(session: AsyncSession, provider_id: uuid.UUID, text: str = "",
                       group: Optional[uuid.UUID] = None) -> dict:
    """{"users": [...], "truncated": bool}, with who is an account already."""
    people, truncated = await _ask(session, provider_id,
                                   lambda d: d.users(text[:100], str(group) if group else None))
    known = {s: i for i, s in (await session.execute(select(IdentityAccount.id, IdentityAccount.subject).where(
        IdentityAccount.provider_id == provider_id))).all()}
    return {"truncated": truncated, "users": [
        {"subject": p.subject, "login": p.login, "upn": p.upn, "display_name": p.display_name, "email": p.email,
         "state": p.state, "account_id": known.get(p.subject)} for p in people]}


async def search_groups(session: AsyncSession, provider_id: uuid.UUID, text: str = "") -> dict:
    groups, truncated = await _ask(session, provider_id, lambda d: d.groups(text[:100]))
    return {"truncated": truncated,
            "groups": [{"subject": g.subject, "name": g.name, "description": g.description} for g in groups]}


async def import_accounts(session: AsyncSession, data: ImportRequest) -> List[AccountRead]:
    provider = await _provider(session, data.provider_id)
    try:
        rows = await service.import_people(session, provider, data.subjects)
    except DirectoryError as e:
        raise HTTPException(502, f"La directory non risponde: {e}")
    if not rows:
        raise HTTPException(404, "Nessuna delle persone indicate è nella directory")
    return await service.read_accounts(session, rows)


async def list_accounts(session: AsyncSession, text: str = "", ids: Optional[List[uuid.UUID]] = None,
                        limit: int = 1000) -> List[AccountRead]:
    query = select(IdentityAccount).order_by(IdentityAccount.display_name, IdentityAccount.login).limit(limit)
    if ids is not None:
        query = query.where(IdentityAccount.id.in_(ids))
    if text.strip():
        t = text.strip()[:100]
        query = query.where(or_(*(c.icontains(t, autoescape=True) for c in (
            IdentityAccount.login, IdentityAccount.display_name, IdentityAccount.upn, IdentityAccount.email))))
    return await service.read_accounts(session, (await session.execute(query)).scalars().all())
