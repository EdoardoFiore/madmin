"""
Accounts and providers: reading the directory, checking who is still valid,
closing the sessions of who is not.

Every 5 minutes the accounts of a provider are read again. An account that is
disabled, expired or gone has its sessions closed: the panel's here, the
modules' through their `identity_hook`, retried until every module did. A
directory that does not answer is not a "no": open sessions stay for
GRACE, new logins are refused meanwhile.

The same check reads the groups of the access profiles (access.py).
"""
import asyncio
import logging
import time
import uuid
from datetime import timedelta
from typing import Callable, Iterable, List, Optional

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.concurrency import spawn_background
from core.secrets import decrypt_setting
from core.timeutil import utcnow

from . import ldap_client, totp
from .ldap_client import Config, DirectoryError, Person
from .models import AccessMember, AccessProfile, AccountRead, IdentityAccount, IdentityLogin, IdentityProvider

logger = logging.getLogger(__name__)

CHECK_EVERY = 300  # seconds
TICK = 30
GRACE = timedelta(hours=4)

# Directory calls at once: each one holds a thread for up to some seconds
_slots = asyncio.Semaphore(8)


def config_of(p: IdentityProvider) -> Config:
    return Config(domain=p.domain, servers=tuple(p.servers or ()), tls=p.tls, ca_pem=p.ca_pem,
                  dns_server=p.dns_server, bind_user=p.bind_user,
                  bind_password=decrypt_setting(p.bind_password) or "", user_base=p.user_base, group_base=p.group_base)


async def in_thread(fn: Callable, *args):
    async with _slots:
        return await asyncio.to_thread(fn, *args)


async def ask(session: AsyncSession, provider: IdentityProvider, fn: Callable):
    """fn(Directory) on a provider, with its state kept up to date. Commits."""
    cfg = config_of(provider)
    # The connection goes back to the pool: a slow directory would otherwise
    # hold one for each login, and stop the whole panel
    await session.commit()
    try:
        out = await in_thread(ldap_client.with_directory, cfg, fn)
    except DirectoryError as e:
        await note_error(session, provider, e)
        raise
    except ldap_client.Refused:
        await note_ok(session, provider)
        raise
    await note_ok(session, provider)
    return out


async def note_ok(session: AsyncSession, provider: IdentityProvider) -> None:
    back = provider.last_error is not None
    provider.last_ok, provider.last_error, provider.lapsed = utcnow(), None, False
    session.add(provider)
    await session.commit()
    if back:
        from core.events import service as events
        events.system("identity.provider_up", f"{provider.name}: directory answering again", obj=provider.name)


async def note_error(session: AsyncSession, provider: IdentityProvider, error: DirectoryError) -> None:
    first = provider.last_error is None
    provider.last_error = f"{error.code}: {error}"[:500]
    session.add(provider)
    await session.commit()
    if first:
        logger.warning(f"identity: {provider.name}: {error}")
        from core.events import service as events
        events.system("identity.provider_down", f"{provider.name}: directory not answering: {error}", level="error",
                      obj=provider.name, data={"code": error.code})


# --- State ------------------------------------------------------------------------

def reachable(provider: IdentityProvider) -> bool:
    """The directory answered recently enough to trust what it said."""
    return provider.last_ok is not None and utcnow() - provider.last_ok <= GRACE


def state_of(account: IdentityAccount, provider: Optional[IdentityProvider]) -> str:
    """"ok", or why this account may not have anything open."""
    if not account.enabled:
        return "blocked"
    if account.provider_id is None:
        return "ok"
    if provider is None or not provider.enabled:
        return "provider_off"
    if account.directory_state != "ok":
        return account.directory_state
    return "ok" if reachable(provider) else "unreachable"


async def provider_of(session: AsyncSession, account: IdentityAccount) -> Optional[IdentityProvider]:
    return await session.get(IdentityProvider, account.provider_id) if account.provider_id else None


async def read_accounts(session: AsyncSession, accounts: Iterable[IdentityAccount]) -> List[AccountRead]:
    from core.auth.models import User
    accounts = list(accounts)
    providers = {p.id: p for p in (await session.execute(select(IdentityProvider))).scalars().all()}
    users = {}
    if accounts:
        rows = await session.execute(select(User.identity_account_id, User.username).where(
            User.identity_account_id.in_([a.id for a in accounts])))
        users = dict(rows.all())
    profiles: dict = {}
    if accounts:
        rows = await session.execute(
            select(AccessMember.account_id, AccessProfile.name).join(
                AccessProfile, AccessProfile.id == AccessMember.profile_id)
            .where(AccessMember.account_id.in_([a.id for a in accounts])).order_by(AccessProfile.name))
        for account_id, name in rows.all():
            profiles.setdefault(account_id, []).append(name)
    out = []
    for a in accounts:
        p = providers.get(a.provider_id)
        out.append(AccountRead(
            id=a.id, provider_id=a.provider_id, provider=p.name if p else None, login=a.login, upn=a.upn,
            display_name=a.display_name or a.login, email=a.email, enabled=a.enabled, state=state_of(a, p),
            last_login=a.last_login, last_check=a.last_check, panel_user=users.get(a.id),
            totp=totp.state(a), profiles=profiles.get(a.id, [])))
    return out


# --- Closing sessions -----------------------------------------------------------------

async def close_sessions(session: AsyncSession, accounts: Iterable[IdentityAccount], why: str,
                         after: float = 0) -> bool:
    """End what these accounts have open, now and until it worked. Commits.
    False when a module could not yet. `after`: the modules close some seconds
    later, for a login being refused right now: closed first, the VPN client
    would never get the answer."""
    from core.auth import service as auth
    from core.auth.models import User
    accounts = list(accounts)
    if not accounts:
        return True
    for a in accounts:
        a.close_pending = True
        a.password_ok_at = None
        session.add(a)
    ids = [a.id for a in accounts]
    await session.execute(delete(IdentityLogin).where(IdentityLogin.account_id.in_(ids)))
    for user in (await session.execute(select(User).where(User.identity_account_id.in_(ids)))).scalars().all():
        auth.revoke_sessions(user)
        session.add(user)
    await session.commit()
    from core.events import service as events
    for a in accounts:
        events.system("identity.sessions_closed", f"sessions of {a.login} closed: {why}", level="warning",
                      obj=a.login, data={"reason": why})
    if after:
        spawn_background(_close_later(after), "identity-close")
        return True
    return await close_pending(session)


async def _close_later(seconds: float) -> None:
    from core.database import async_session_maker
    await asyncio.sleep(seconds)
    async with async_session_maker() as session:
        await close_pending(session)


async def close_pending(session: AsyncSession) -> bool:
    """Ask the modules to close what is still to be closed."""
    rows = (await session.execute(
        select(IdentityAccount).where(IdentityAccount.close_pending == True))).scalars().all()  # noqa: E712
    if not rows:
        return True
    from core.modules.loader import module_loader
    failed = await module_loader.run_identity_hooks(session, [a.id for a in rows])
    if failed:
        logger.error(f"identity: sessions not closed by {', '.join(failed)}: tried again")
        return False
    for a in rows:
        a.close_pending = False
        session.add(a)
    await session.commit()
    return True


# --- Checks -------------------------------------------------------------------------

def refresh(account: IdentityAccount, person: Optional[Person]) -> bool:
    """The directory's answer on an account. True when it just stopped being valid."""
    was = account.directory_state
    account.directory_state = person.state if person else "missing"
    account.last_check = utcnow()
    if person:
        account.login, account.upn = person.login, person.upn
        account.display_name, account.email = person.display_name, person.email
    return was == "ok" and account.directory_state != "ok"


async def check(session: AsyncSession, provider: IdentityProvider,
                accounts: Optional[List[IdentityAccount]] = None) -> None:
    """Read accounts again from their directory (all of the provider's by default)."""
    if accounts is None:
        accounts = list((await session.execute(
            select(IdentityAccount).where(IdentityAccount.provider_id == provider.id))).scalars().all())
    subjects = [a.subject for a in accounts]
    people = await ask(session, provider, lambda d: d.by_subject(subjects) if subjects else d.base and {})
    gone = []
    for a in accounts:
        if refresh(a, people.get(a.subject)):
            gone.append(a)
        session.add(a)
    await session.commit()
    for a in gone:
        await close_sessions(session, [a], a.directory_state)


async def lapse(session: AsyncSession, provider: IdentityProvider) -> None:
    """The directory has not answered for longer than GRACE: close everything once."""
    if provider.lapsed or reachable(provider):
        return
    provider.lapsed = True
    session.add(provider)
    accounts = (await session.execute(
        select(IdentityAccount).where(IdentityAccount.provider_id == provider.id))).scalars().all()
    await close_sessions(session, accounts, "unreachable")
    await session.commit()


async def run_checks() -> None:
    """The background loop."""
    from . import access
    from core.database import async_session_maker
    due: dict = {}

    async def step(what: str, fn: Callable):
        """One part of the round, in a session of its own: when it fails the
        others go on, or a module in trouble would stop the directories' checks."""
        try:
            async with async_session_maker() as session:
                return await fn(session)
        except Exception as e:
            logger.error(f"identity checks: {what}: {e}", exc_info=True)

    async def enabled(session: AsyncSession) -> list:
        return (await session.execute(
            select(IdentityProvider.id).where(IdentityProvider.enabled == True))).scalars().all()  # noqa: E712

    while True:
        await step("sessions to close", close_pending)
        await step("access profiles", access.retry)
        for pid in await step("directories", enabled) or []:
            if time.monotonic() < due.get(pid, 0):
                continue
            due[pid] = time.monotonic() + CHECK_EVERY
            await step(f"directory {pid}", lambda session: _check_provider(session, pid))
        await asyncio.sleep(TICK)


async def _check_provider(session: AsyncSession, provider_id: uuid.UUID) -> None:
    from . import access
    provider = await session.get(IdentityProvider, provider_id)
    if provider is None:
        return
    try:
        await check(session, provider)
        await access.sync(session, provider)
    except DirectoryError:
        await lapse(session, provider)


# --- Import --------------------------------------------------------------------------

async def import_people(session: AsyncSession, provider: IdentityProvider,
                        subjects: Iterable[uuid.UUID]) -> List[IdentityAccount]:
    """Accounts of people picked in the directory, new or already there. What
    they are called comes from the directory, not from who asks. Commits."""
    wanted = [str(s) for s in subjects]
    people = await ask(session, provider, lambda d: d.by_subject(wanted))
    known = {a.subject: a for a in (await session.execute(select(IdentityAccount).where(
        IdentityAccount.provider_id == provider.id, IdentityAccount.subject.in_(wanted)))).scalars().all()}
    out, gone = [], []
    for s in wanted:
        p = people.get(s)
        if p is None:
            continue
        account = known.get(s) or IdentityAccount(provider_id=provider.id, subject=s, login=p.login)
        if refresh(account, p) and s in known:
            gone.append(account)
        session.add(account)
        out.append(account)
    await session.commit()
    await close_sessions(session, gone, "disabled")
    return out


async def count_accounts(session: AsyncSession) -> dict:
    rows = await session.execute(select(IdentityAccount.provider_id, func.count()).group_by(IdentityAccount.provider_id))
    return dict(rows.all())
