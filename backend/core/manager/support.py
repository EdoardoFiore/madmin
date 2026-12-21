"""
Temporary support access opened by the manager.

UI: a hidden superuser account (User.is_manager_support) that expires with the
support session. It has an unusable random password: the only way in is a
one-time ticket (32 random bytes, valid 2 minutes, kept here only as a hash)
that the operator exchanges at POST /api/auth/token/manager-ticket. The account
does not appear in user management or in backups; what it does is in the
audit log under its name (mgr-<operator>-<suffix>).

SSH: see sshd.py (certificate + principal for root while the grant is open).

Neither opens without the customer: support.ui.open and support.ssh.grant
check policy.py (a consent until a time, or the standing "sempre consentita")
and refuse with "precondition" otherwise; under a consent the account and the
grant end with it, and withdrawing it ends them now (end_support).

A sweeper removes expired accounts and grants every minute, and tells the
manager; the expiry is also enforced on every request (get_current_user) and by
sshd itself (certificate validity, expiry-time on the principal).
"""
import asyncio
import hashlib
import json
import logging
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple
import uuid

from pydantic import Field
from sqlmodel import select

from . import identity as ident, policy, protocol, sshd
from .commands import CommandArgs, CommandContext, CommandError, command
from core.timeutil import as_utc, utcnow

logger = logging.getLogger(__name__)

TICKET_TTL = 120
SWEEP_INTERVAL = 60

# sha256(ticket) -> (user_id, monotonic expiry)
_tickets: Dict[str, Tuple[uuid.UUID, float]] = {}


def _hash(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()


def _new_ticket(user_id: uuid.UUID) -> str:
    ticket = secrets.token_urlsafe(32)
    _tickets[_hash(ticket)] = (user_id, time.monotonic() + TICKET_TTL)
    return ticket


def redeem_ticket(ticket: str) -> Optional[uuid.UUID]:
    """The account a ticket opens, once: the ticket is consumed either way."""
    if not ticket or len(ticket) > 100:
        return None
    entry = _tickets.pop(_hash(ticket), None)
    if entry is None or entry[1] < time.monotonic():
        return None
    return entry[0]


def _purge_tickets() -> None:
    now = time.monotonic()
    for key in [k for k, (_, exp) in _tickets.items() if exp < now]:
        _tickets.pop(key, None)


# --- UI accounts ---

class UiOpenArgs(CommandArgs):
    minutes: int = Field(default=60, ge=protocol.SUPPORT_MINUTES_MIN, le=protocol.SUPPORT_MINUTES_MAX)
    # Ask a new ticket for an account already open (link lost, ticket expired)
    username: Optional[str] = Field(default=None, pattern=r"^mgr-[a-z0-9._-]{1,45}$")


def _allowed_until(kind: str, minutes: int) -> datetime:
    """The end of an access of `kind` asked for `minutes`, within what the
    customer allowed; CommandError "precondition" when nothing is allowed."""
    allowed = policy.allowance(kind)
    if allowed is None:
        what = "al pannello" if kind == "ui" else "SSH"
        raise CommandError(f"assistenza {what} non consentita dal cliente", protocol.ERR_PRECONDITION)
    end = time.time() + minutes * 60
    if allowed != float("inf"):
        end = min(end, allowed)
    return datetime.fromtimestamp(int(end), timezone.utc)


# Version 2: refused without the customer's consent (policy.py)
@command(protocol.CMD_SUPPORT_UI_OPEN, UiOpenArgs, timeout=30, version=2)
async def _ui_open(args: UiOpenArgs, ctx: CommandContext) -> dict:
    from core.auth.models import User
    from core.auth.service import get_password_hash
    from core.database import async_session_maker

    until = await asyncio.to_thread(_allowed_until, "ui", args.minutes)    # aware: User.expires_at is timestamptz
    async with async_session_maker() as session:
        if args.username:
            user = (await session.execute(select(User).where(
                User.username == args.username, User.is_manager_support == True))).scalar_one_or_none()  # noqa: E712
            if user is None or user.expires_at is None or user.expires_at <= utcnow():
                raise CommandError("sessione di supporto non trovata o scaduta", protocol.ERR_PRECONDITION)
        else:
            name = ctx.operator.lower().replace("@", ".")[:30]
            user = User(
                username=f"mgr-{name}-{secrets.token_hex(3)}",
                hashed_password=await asyncio.to_thread(get_password_hash, secrets.token_urlsafe(48)),
                is_active=True,
                is_superuser=True,
                is_manager_support=True,
                expires_at=until,
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
        ticket = _new_ticket(user.id)
        from core.events import service as events
        events.user("manager.support_ui", f"manager support access to the panel for {ctx.operator}",
                    level="warning", actor=f"manager:{ctx.operator}", obj=user.username,
                    data={"until": user.expires_at.isoformat()})
        return {
            "username": user.username,
            "ticket": ticket,
            "ticket_ttl": TICKET_TTL,
            "expires_at": user.expires_at.replace(tzinfo=timezone.utc).isoformat(),
            "login_path": "/login.html",
        }


class UiCloseArgs(CommandArgs):
    username: Optional[str] = Field(default=None, pattern=r"^mgr-[a-z0-9._-]{1,45}$")


async def _delete_support_users(username: Optional[str] = None, only_expired: bool = False) -> list:
    from core.auth.models import User
    from core.database import async_session_maker

    async with async_session_maker() as session:
        query = select(User).where(User.is_manager_support == True)  # noqa: E712
        if username:
            query = query.where(User.username == username)
        if only_expired:
            query = query.where(User.expires_at <= utcnow())
        users = (await session.execute(query)).scalars().all()
        names = [u.username for u in users]
        ids = {u.id for u in users}
        for u in users:
            await session.delete(u)
        if users:
            await session.commit()
    # A ticket not yet redeemed must not outlive its account
    for key in [k for k, (u_id, _) in _tickets.items() if u_id in ids]:
        _tickets.pop(key, None)
    return names


@command(protocol.CMD_SUPPORT_UI_CLOSE, UiCloseArgs, timeout=30)
async def _ui_close(args: UiCloseArgs, ctx: CommandContext) -> dict:
    return {"closed": await _delete_support_users(args.username)}


# --- SSH grant ---

class SshGrantArgs(CommandArgs):
    minutes: int = Field(default=60, ge=protocol.SUPPORT_MINUTES_MIN, le=protocol.SUPPORT_MINUTES_MAX)


def _grant_state() -> Optional[datetime]:
    raw = ident.read_file("ssh_grant.json")
    if not raw:
        return None
    try:
        return as_utc(datetime.fromisoformat(json.loads(raw)["expires_at"]))
    except (ValueError, KeyError):
        return None


def ssh_grant_active() -> bool:
    exp = _grant_state()
    return exp is not None and exp > datetime.now(timezone.utc)


async def _grant(instance_id: str, expires_at: datetime) -> datetime:
    await sshd.grant(instance_id, expires_at)
    ident.write_private("ssh_grant.json", json.dumps({"expires_at": expires_at.isoformat()}).encode())
    return expires_at


async def _revoke_grant() -> None:
    await sshd.revoke()
    try:
        os.unlink(os.path.join(ident.manager_dir(), "ssh_grant.json"))
    except FileNotFoundError:
        pass


# Version 2: refused without the customer's consent (policy.py)
@command(protocol.CMD_SUPPORT_SSH_GRANT, SshGrantArgs, timeout=60, version=2)
async def _ssh_grant(args: SshGrantArgs, ctx: CommandContext) -> dict:
    from .client import manager_agent
    if manager_agent.identity is None:
        raise CommandError("istanza non registrata", protocol.ERR_PRECONDITION)
    until = await asyncio.to_thread(_allowed_until, "ssh", args.minutes)
    try:
        expires_at = await _grant(manager_agent.identity.instance_id, until)
    except RuntimeError as e:
        raise CommandError(str(e))
    from core.events import service as events
    events.user("manager.support_ssh", f"manager support SSH access for {ctx.operator}", level="warning",
                actor=f"manager:{ctx.operator}", data={"until": expires_at.isoformat()})
    return {
        "user": sshd.SUPPORT_USER,
        "principal": sshd.principal(manager_agent.identity.instance_id),
        "expires_at": expires_at.isoformat(),
    }


@command(protocol.CMD_SUPPORT_SSH_REVOKE, timeout=30)
async def _ssh_revoke(args: CommandArgs, ctx: CommandContext) -> dict:
    try:
        await _revoke_grant()
    except RuntimeError as e:
        raise CommandError(str(e))
    return {}


async def support_state() -> dict:
    """Support access open here (report.state.support): the manager closes the
    sessions it still believes open."""
    from core.auth.models import User
    from core.database import async_session_maker

    async with async_session_maker() as session:
        users = (await session.execute(select(User.username).where(
            User.is_manager_support == True, User.expires_at > utcnow()  # noqa: E712
        ))).scalars().all()
    expires = await asyncio.to_thread(_grant_state)
    ssh_open = expires is not None and expires > datetime.now(timezone.utc)
    return {
        "ui": sorted(users),
        "ssh": {"open": ssh_open, "expires_at": int(expires.timestamp()) if ssh_open else None},
        **await asyncio.to_thread(policy.state),
    }


async def ui_session_active() -> bool:
    from core.auth.models import User
    from core.database import async_session_maker

    async with async_session_maker() as session:
        row = (await session.execute(select(User.id).where(
            User.is_manager_support == True, User.expires_at > utcnow()  # noqa: E712
        ).limit(1))).first()
    return row is not None


# --- End of the customer's consent ---

async def end_support(kinds) -> list:
    """Closes the support access of `kinds` ("ui", "ssh") now: the accounts,
    the SSH grant, and the session channel when nothing is allowed any more.
    Returns what was closed."""
    from .client import manager_agent
    closed = []
    if "ui" in kinds:
        closed += await _delete_support_users()
    if "ssh" in kinds and await asyncio.to_thread(ssh_grant_active):
        try:
            await _revoke_grant()
            closed.append("ssh")
        except RuntimeError as e:
            # the grant still ends at its expiry-time, checked by sshd
            logger.error("Manager: SSH grant not revoked: %s", e)
    allowed = [await asyncio.to_thread(policy.allowance, k) for k in protocol.SUPPORT_KINDS]
    if all(a is None for a in allowed):
        await manager_agent.session.close()
    manager_agent.wake()
    return closed


def not_standing(kinds) -> list:
    s = policy.standing()
    return [k for k in kinds if not s[k]]


# --- Expiry ---

async def sweep_once() -> None:
    from .client import manager_agent
    _purge_tickets()
    if await asyncio.to_thread(policy.expire):
        logger.info("Manager support consent ended")
        from core.events import service as events
        events.system("manager.support_consent_ended", "customer consent to manager support ended")
        await end_support(not_standing(protocol.SUPPORT_KINDS))
    expired = await _delete_support_users(only_expired=True)
    if expired:
        logger.info("Manager support accounts expired: %s", ", ".join(expired))
        from core.events import service as events
        events.system("manager.support_expired", f"manager support access expired: {', '.join(expired)}")
        manager_agent.wake()   # the next report's state tells the manager
    exp = await asyncio.to_thread(_grant_state)
    if exp is not None and exp <= datetime.now(timezone.utc):
        await _revoke_grant()
        logger.info("Manager support SSH grant expired")
        from core.events import service as events
        events.system("manager.support_expired", "manager support SSH access expired")
        manager_agent.wake()


async def sweeper() -> None:
    try:
        await drop_stale_trust()
    except Exception:
        logger.exception("Manager: sshd setup not checked")
    while True:
        try:
            await sweep_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Manager support sweeper error")
        await asyncio.sleep(SWEEP_INTERVAL)


async def cleanup_all() -> None:
    """Close every support access and undo the sshd setup (unenroll)."""
    _tickets.clear()
    try:
        await _delete_support_users()
    except Exception as e:
        logger.warning("Manager support accounts not removed: %s", e)
    try:
        await _revoke_grant()
    except RuntimeError as e:
        # an open grant still ends at its expiry-time, checked by sshd
        logger.error("Manager: SSH grant not revoked: %s", e)
    try:
        await sshd.remove_all()
    except RuntimeError as e:
        logger.error("Manager: sshd setup not removed, tried again when MADMIN restarts: %s", e)


async def drop_stale_trust() -> None:
    """At startup: sshd must not trust the CA of a manager this instance left
    or was revoked by. Left there by 2.56.0-2.56.3, which could not remove it
    from the panel, or by a removal that failed."""
    if not await asyncio.to_thread(sshd.installed):
        return
    try:
        identity = await asyncio.to_thread(ident.load_identity)
    except ident.ManagerIdentityError as e:
        logger.warning("Manager: identity not readable, sshd setup left as it is: %s", e)
        return
    if identity is not None and not identity.revoked:
        return
    try:
        await sshd.remove_all()
        logger.info("Manager: SSH CA of a manager no longer in use removed from sshd")
    except RuntimeError as e:
        logger.error("Manager: sshd setup not removed: %s", e)
