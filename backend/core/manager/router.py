"""
The manager as this instance's administrators see it (/api/manager): the
connection and what it shares (link mode), leaving it, the support access
they allow, the backups kept there.

Superusers only, never the manager's own support accounts: what an operator
may do on this instance is the customer's to decide. Giving access (a consent,
the standing "sempre consentita") and restoring ask for the password again,
and the 2FA code (core.auth.reauth): a stolen session is not enough. Taking
access back (withdraw, refuse a request, standing off, presence only) does
not: it must be one click away. Leaving the manager asks for it too (licensed
modules and the security updates depend on it).
"""
import asyncio
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth.dependencies import require_superuser
from core.auth.models import User
from core.auth.reauth import Reauth, require_reauth
from core.database import get_session
from core.http import get_client_ip

from . import identity as ident, policy, protocol

router = APIRouter(prefix="/api/manager", tags=["Manager"])


def _admin(user: User = Depends(require_superuser())) -> User:
    if user.is_manager_support:
        raise HTTPException(403, "Non disponibile agli account di assistenza del manager")
    return user


def _event(name: str, message: str, user: User, request: Request, data: Optional[dict] = None) -> None:
    from core.events import service as events
    events.user(name, message, level="warning", actor=user.username, client_ip=get_client_ip(request),
                data=data or {})


async def _status() -> dict:
    from .client import manager_agent
    from .support import support_state
    identity = manager_agent.identity
    if identity is None:
        try:
            identity = await asyncio.to_thread(ident.load_identity)
        except ident.ManagerIdentityError:
            identity = None
    raw = await asyncio.to_thread(ident.read_file, "status.json")
    try:
        status = json.loads(raw) if raw else {}
    except ValueError:
        status = {}
    support = await support_state()
    from .licenses import licensed_features
    features = await asyncio.to_thread(licensed_features)
    return {
        "mode": await asyncio.to_thread(policy.mode),
        "repo": await asyncio.to_thread(ident.load_repo),
        # {feature: exp}: the banner warns LICENSE_WARN_DAYS before a token ends
        "licenses": features,
        "enrolled": identity is not None and not identity.revoked,
        "revoked": bool(identity and identity.revoked),
        "pending": identity is None and await asyncio.to_thread(ident.load_pending) is not None,
        "instance_id": identity.instance_id if identity else None,
        "manager_url": identity.manager_url if identity else None,
        "enrolled_at": identity.enrolled_at if identity else None,
        "connected": bool(manager_agent.connected),
        "status_at": status.get("at"),
        "error": status.get("error"),
        "support": {
            "consent": await asyncio.to_thread(policy.consent),
            "standing": await asyncio.to_thread(policy.standing),
            "request": manager_agent.support_request,
            "open": {"ui": support["ui"], "ssh": support["ssh"]},
            "consent_hours_max": protocol.SUPPORT_CONSENT_HOURS_MAX,
        },
    }


@router.get("")
async def status(_user: User = Depends(_admin)) -> dict:
    return await _status()


class ConsentIn(Reauth):
    ui: bool = False
    ssh: bool = False
    hours: int = Field(ge=1, le=protocol.SUPPORT_CONSENT_HOURS_MAX)
    # The request this consent answers (shown by the manager to its operator)
    request_id: Optional[str] = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9-]{1,64}$")
    # Why (the request's reason by default): the operators see it and do not
    # have to write one again when they open access
    reason: str = Field(default="", max_length=protocol.SUPPORT_REASON_MAX)


def _enrolled():
    from .client import manager_agent
    if manager_agent.identity is None:
        raise HTTPException(409, "Istanza non collegata a un manager")
    return manager_agent


@router.post("/support/consent")
async def give_consent(data: ConsentIn, request: Request, user: User = Depends(_admin),
                       session: AsyncSession = Depends(get_session)) -> dict:
    """Allows the manager's operators UI and/or SSH support access for
    `hours` (1-24); replaces a consent in force."""
    agent = _enrolled()
    if not (data.ui or data.ssh):
        raise HTTPException(400, "Scegliere l'accesso al pannello, SSH o entrambi")
    await require_reauth(session, request, user, data)
    before = await asyncio.to_thread(policy.consent)
    c = await asyncio.to_thread(policy.give_consent, data.ui, data.ssh, data.hours, user.username, data.request_id,
                                None, data.reason)
    # Narrowed (SSH no longer allowed, say): what it no longer covers ends now
    if before:
        from .support import end_support, not_standing
        dropped = [k for k in protocol.SUPPORT_KINDS if before[k] and not c[k]]
        if dropped:
            await end_support(not_standing(dropped))
    current = agent.support_request
    if current and current["id"] == data.request_id:
        agent.support_request = None     # answered: the banner goes now, not at the next report
    kinds = "+".join(k for k in protocol.SUPPORT_KINDS if c[k])
    _event("manager.support_consent", f"manager support ({kinds}) allowed by {user.username} for {data.hours} h",
           user, request, {"ui": c["ui"], "ssh": c["ssh"], "until": c["until"], "request_id": data.request_id,
                           "reason": c["reason"]})
    agent.wake()
    return await _status()


@router.post("/support/consent/withdraw")
async def withdraw_consent(request: Request, user: User = Depends(_admin)) -> dict:
    """Ends the consent now, and the support access open under it."""
    from .support import end_support, not_standing
    previous = await asyncio.to_thread(policy.withdraw_consent)
    closed = await end_support(not_standing(protocol.SUPPORT_KINDS))
    if previous:
        _event("manager.support_consent_withdrawn", f"manager support consent withdrawn by {user.username}",
               user, request, {"closed": closed})
    return await _status()


class StandingIn(BaseModel):
    ui: bool = False
    ssh: bool = False
    # Needed only to allow more than now
    password: Optional[str] = Field(default=None, max_length=256)
    otp: Optional[str] = Field(default=None, max_length=20)


@router.put("/support/standing")
async def set_standing(data: StandingIn, request: Request, user: User = Depends(_admin),
                       session: AsyncSession = Depends(get_session)) -> dict:
    """"Sempre consentita": the manager's operators open support access
    without asking, until this is turned off."""
    _enrolled()
    before = await asyncio.to_thread(policy.standing)
    widened = (data.ui and not before["ui"]) or (data.ssh and not before["ssh"])
    if widened:
        if not data.password:
            raise HTTPException(400, "Confermare con la password")
        await require_reauth(session, request, user, Reauth(password=data.password, otp=data.otp))
    after = await asyncio.to_thread(policy.set_standing, data.ui, data.ssh, user.username)
    dropped = [k for k in protocol.SUPPORT_KINDS if before[k] and not after[k]]
    if dropped:
        from .support import end_support
        consent = await asyncio.to_thread(policy.consent)
        await end_support([k for k in dropped if not (consent and consent[k])])
    if widened or dropped:
        _event("manager.support_standing", f"standing manager support set by {user.username}: "
               f"UI {'on' if after['ui'] else 'off'}, SSH {'on' if after['ssh'] else 'off'}",
               user, request, {"ui": after["ui"], "ssh": after["ssh"]})
    from .client import manager_agent
    manager_agent.wake()
    return await _status()


@router.post("/support/requests/{request_id}/reject")
async def reject_request(request_id: str, request: Request, user: User = Depends(_admin)) -> dict:
    if not 1 <= len(request_id) <= 64:
        raise HTTPException(400, "Richiesta non valida")
    from .client import manager_agent
    await asyncio.to_thread(policy.reject, request_id)
    current = manager_agent.support_request
    if current and current["id"] == request_id:
        manager_agent.support_request = None
    _event("manager.support_rejected", f"manager support request refused by {user.username}",
           user, request, {"request_id": request_id, "operator": (current or {}).get("operator")})
    manager_agent.wake()
    return await _status()


# --- Link mode, leaving ---

class ModeIn(BaseModel):
    mode: str = Field(pattern="^(managed|presence)$")
    # Needed only to share more (back to managed)
    password: Optional[str] = Field(default=None, max_length=256)
    otp: Optional[str] = Field(default=None, max_length=20)


@router.put("/mode")
async def set_mode(data: ModeIn, request: Request, user: User = Depends(_admin),
                   session: AsyncSession = Depends(get_session)) -> dict:
    """managed: the manager sees and manages the instance (support with
    consent, backups, updates). presence: it sees only name, version and
    address, and installs licenses."""
    agent = _enrolled()
    before = await asyncio.to_thread(policy.mode)
    if data.mode == before:
        return await _status()
    if data.mode == protocol.MODE_MANAGED:
        if not data.password:
            raise HTTPException(400, "Confermare con la password")
        await require_reauth(session, request, user, Reauth(password=data.password, otp=data.otp))
    await asyncio.to_thread(policy.set_mode, data.mode, user.username)
    if data.mode == protocol.MODE_PRESENCE:
        from .support import end_support
        await end_support(list(protocol.SUPPORT_KINDS))
        agent.support_request = None
        await agent.session.close()
    _event("manager.mode", f"manager link set to {data.mode} by {user.username}", user, request,
           {"mode": data.mode, "before": before})
    agent.wake()
    return await _status()


class DisconnectIn(Reauth):
    # Keep the manager as the release repository (security updates)
    keep_repo: bool = True


@router.post("/disconnect")
async def disconnect(data: DisconnectIn, request: Request, user: User = Depends(_admin),
                     session: AsyncSession = Depends(get_session)) -> dict:
    """Leave the manager: keeping it as the release repository (disconnected)
    or not at all (standalone). Refused (409) while a license is active."""
    from .client import manager_agent
    from .enroll import LicensesActive, check_no_licenses, disconnect_keep_repo, unenroll
    agent = _enrolled()
    try:
        await asyncio.to_thread(check_no_licenses)
    except LicensesActive as e:
        raise HTTPException(409, str(e))
    await require_reauth(session, request, user, data)
    url = agent.identity.manager_url
    try:
        if data.keep_repo:
            await disconnect_keep_repo()
        else:
            await unenroll(notify=True, force=False)
    except LicensesActive as e:
        raise HTTPException(409, str(e))
    except ident.ManagerIdentityError as e:
        raise HTTPException(502, str(e))
    except Exception as e:
        raise HTTPException(502, f"Manager non raggiungibile ({type(e).__name__})")
    # The agent notices within 30 s: the page must not show the old link meanwhile
    manager_agent.identity = None
    manager_agent.connected = False
    manager_agent.support_request = None
    await manager_agent.session.close()
    _event("manager.left",
           f"instance left the manager {url} ({'keeping its release repository' if data.keep_repo else 'standalone'}) "
           f"by {user.username}", user, request, {"url": url, "keep_repo": data.keep_repo})
    return await _status()


@router.post("/repo/forget")
async def forget_repo(data: Reauth, request: Request, user: User = Depends(_admin),
                      session: AsyncSession = Depends(get_session)) -> dict:
    """Drop the repository kept after leaving: the instance is standalone."""
    repo = await asyncio.to_thread(ident.load_repo)
    if repo is None:
        raise HTTPException(409, "Nessun repository del manager")
    await require_reauth(session, request, user, data)
    await asyncio.to_thread(ident.remove_repo)
    _event("manager.repo_forgotten", f"release repository {repo['url']} dropped by {user.username}",
           user, request, {"url": repo["url"]})
    return await _status()


# --- Release index (updates.py) ---

_CHECK_GAP = 30.0
_last_check = [0.0]


@router.get("/updates")
async def updates_status(_user: User = Depends(_admin)) -> dict:
    """The repository's signed index as it concerns this installation."""
    from . import updates
    return await asyncio.to_thread(updates.summary)


@router.post("/updates/check")
async def updates_check(_user: User = Depends(_admin)) -> dict:
    """Fetch the repository's index now (at most every _CHECK_GAP seconds)."""
    import time
    from . import updates
    now = time.monotonic()
    if now - _last_check[0] < _CHECK_GAP:
        raise HTTPException(429, "Controllo appena eseguito: riprovare tra qualche secondo")
    _last_check[0] = now
    return await updates.refresh()


# --- Backups kept by the manager ---

@router.get("/backups")
async def backups(_user: User = Depends(_admin)) -> list:
    """This instance's backups on the manager; none without a manager."""
    from .backups import remote_backups
    from .client import manager_agent
    from .commands import CommandError
    if manager_agent.identity is None:
        return []
    try:
        return await remote_backups()
    except CommandError as e:
        raise HTTPException(502, str(e))


@router.post("/backups/{backup_id}/restore")
async def restore(backup_id: str, data: Reauth, request: Request, user: User = Depends(_admin),
                  session: AsyncSession = Depends(get_session)) -> dict:
    """Restores the configuration from one of this instance's backups on the
    manager; MADMIN restarts afterwards."""
    from .backups import restore as do_restore
    from .commands import CommandError
    _enrolled()
    await require_reauth(session, request, user, data)
    try:
        return await do_restore(backup_id, user.username)
    except CommandError as e:
        raise HTTPException(409 if e.code == protocol.ERR_PRECONDITION else 400, str(e))
