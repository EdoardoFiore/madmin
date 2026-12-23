"""
/api/identity: providers (superuser: they decide who can get in) and people
(`users.view` / `users.manage`).
"""
import asyncio
import logging
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import service as auth
from core.auth.dependencies import require_permission, require_superuser
from core.auth.models import User
from core.database import get_session
from core.events import service as events
from core.secrets import encrypt_setting
from core.timeutil import utcnow

from . import access, api, ldap_client, service, totp
from .ldap_client import DirectoryError
from .models import (
    AccessMember, AccessProfile, AccountRead, AccountUpdate, CertificateRequest, DiscoverRequest, IdentityAccount, IdentityProvider,
    ImportRequest, LocalAccountCreate, PanelAccessRequest, ProfileMembers, ProfileRead, ProfileWrite,
    ProviderRead, ProviderWrite, SourceRead,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/identity", tags=["Identity"])


def _refuse_support(actor: User) -> None:
    from core.auth.router import _refuse_manager_support
    _refuse_manager_support(actor)


def _bad_gateway(e: DirectoryError) -> HTTPException:
    return HTTPException(502, detail=str(e))


# --- Providers --------------------------------------------------------------------

@router.get("/providers", response_model=List[ProviderRead])
async def list_providers(_user: User = Depends(require_superuser()), session: AsyncSession = Depends(get_session)):
    counts = await service.count_accounts(session)
    rows = (await session.execute(select(IdentityProvider).order_by(IdentityProvider.name))).scalars().all()
    return [_provider_read(p, counts.get(p.id, 0)) for p in rows]


def _provider_read(p: IdentityProvider, accounts: int = 0) -> ProviderRead:
    return ProviderRead(**p.model_dump(exclude={"bind_password", "created_at", "lapsed"}), accounts=accounts)


@router.post("/providers/discover")
async def discover(data: DiscoverRequest, _user: User = Depends(require_superuser())):
    """The domain controllers the domain publishes in DNS (none = type them)."""
    try:
        return {"servers": await service.in_thread(ldap_client.discover, data.domain, data.dns_server)}
    except DirectoryError as e:
        raise _bad_gateway(e)


@router.post("/providers/certificate")
async def certificate(data: CertificateRequest, _user: User = Depends(require_superuser())):
    """The certificate a controller shows, not verified: to compare its
    fingerprint and trust it. No credential is sent."""
    try:
        return await service.in_thread(ldap_client.certificate, data.server, data.tls, data.dns_server)
    except DirectoryError as e:
        raise _bad_gateway(e)


async def _get_provider(session: AsyncSession, provider_id: uuid.UUID) -> IdentityProvider:
    p = await session.get(IdentityProvider, provider_id)
    if p is None:
        raise HTTPException(404, "Directory non trovata")
    return p


def _apply(p: IdentityProvider, data: ProviderWrite) -> IdentityProvider:
    for field in ("name", "enabled", "domain", "servers", "tls", "ca_pem", "dns_server", "bind_user",
                  "user_base", "group_base"):
        setattr(p, field, getattr(data, field))
    if data.bind_password:
        p.bind_password = encrypt_setting(data.bind_password)
    return p


def _password_for(data: ProviderWrite, stored: Optional[IdentityProvider]) -> None:
    """The stored password goes only where it was saved for: with other
    servers, CA or account it is typed again, or a changed server would get it."""
    if data.bind_password:
        return
    if stored is None or not stored.bind_password:
        raise HTTPException(400, "Serve la password dell'account di servizio")
    same = all(getattr(data, f) == getattr(stored, f)
               for f in ("domain", "tls", "ca_pem", "dns_server", "bind_user")) \
        and set(data.servers) <= set(stored.servers or [])
    if not same:
        raise HTTPException(400, "Collegamento modificato: reinserire la password dell'account di servizio")


async def _with(data: ProviderWrite, stored: Optional[IdentityProvider], look) -> dict:
    """look(Directory) with settings that are not saved."""
    _password_for(data, stored)
    cfg = service.config_of(IdentityProvider(
        **data.model_dump(exclude={"bind_password"}),
        bind_password=encrypt_setting(data.bind_password) if data.bind_password else stored.bind_password))
    try:
        return await service.in_thread(ldap_client.with_directory, cfg, look)
    except DirectoryError as e:
        raise _bad_gateway(e)


async def _try(data: ProviderWrite, stored: Optional[IdentityProvider], known: Optional[dict] = None) -> dict:
    """Sign in with the service account and look: what the wizard shows.
    `known` = {subject: login} of the accounts there are: who of them is no
    longer found with these settings is in `outside`."""
    def look(d: ldap_client.Directory) -> dict:
        d.check_bases()
        people, more = d.users(limit=5)
        groups, _ = d.groups(limit=5)
        found = d.by_subject(list(known)) if known else {}
        return {"server": d.host, "base": d.user_base, "more_users": more,
                "outside": sorted(login for s, login in (known or {}).items() if s not in found),
                "users": [{"login": p.login, "display_name": p.display_name} for p in people],
                "groups": [g.name for g in groups]}
    found = await _with(data, stored, look)
    if not found["users"]:
        raise HTTPException(400, "Collegamento riuscito, ma l'account di servizio non vede alcun utente"
                                 + (f" in {data.user_base}" if data.user_base else ""))
    return found


@router.post("/providers/test")
async def test_provider(data: ProviderWrite, provider_id: Optional[uuid.UUID] = Query(None),
                        _user: User = Depends(require_superuser()), session: AsyncSession = Depends(get_session)):
    """Try the settings without saving them."""
    if provider_id is None:
        return await _try(data, None)
    p = await _get_provider(session, provider_id)
    known = dict((await session.execute(select(IdentityAccount.subject, IdentityAccount.login).where(
        IdentityAccount.provider_id == p.id, IdentityAccount.directory_state != "missing"))).all())
    return await _try(data, p, known)


@router.post("/providers/containers")
async def list_containers(data: ProviderWrite, provider_id: Optional[uuid.UUID] = Query(None),
                          _user: User = Depends(require_superuser()), session: AsyncSession = Depends(get_session)):
    """The organizational units of the domain, to choose where to look."""
    def look(d: ldap_client.Directory) -> dict:
        containers, truncated = d.containers()
        return {"base": d.base, "containers": containers, "truncated": truncated}
    return await _with(data, await _get_provider(session, provider_id) if provider_id else None, look)


@router.post("/providers", response_model=ProviderRead, status_code=201)
async def create_provider(data: ProviderWrite, user: User = Depends(require_superuser()),
                          session: AsyncSession = Depends(get_session)):
    _refuse_support(user)
    await _try(data, None)
    p = _apply(IdentityProvider(name=data.name, domain=data.domain, bind_user=data.bind_user), data)
    p.last_ok = utcnow()
    session.add(p)
    await session.commit()
    events.user("identity.provider_created", f"directory {p.name} added", obj=p.name, data={"domain": p.domain})
    return _provider_read(p)


@router.put("/providers/{provider_id}", response_model=ProviderRead)
async def update_provider(provider_id: uuid.UUID, data: ProviderWrite, user: User = Depends(require_superuser()),
                          session: AsyncSession = Depends(get_session)):
    _refuse_support(user)
    p = await _get_provider(session, provider_id)
    accounts = (await service.count_accounts(session)).get(p.id, 0)
    if data.domain != p.domain and accounts:
        raise HTTPException(409, "Il dominio non si cambia: gli account importati appartengono a questo. "
                                 "Aggiungere una nuova directory")
    was, moved = p.enabled, data.user_base != p.user_base
    if data.enabled:
        await _try(data, p)
        p.last_ok, p.last_error, p.lapsed = utcnow(), None, False
    else:
        _password_for(data, p)
    _apply(p, data)
    session.add(p)
    await session.commit()
    if was and not p.enabled:
        rows = (await session.execute(
            select(IdentityAccount).where(IdentityAccount.provider_id == p.id))).scalars().all()
        await service.close_sessions(session, rows, "provider_off")
    if moved and p.enabled:
        # who is now outside loses access at once, who is back inside gets it again
        try:
            await service.check(session, p)
            await access.sync(session, p)
        except DirectoryError as e:
            logger.warning(f"directory {p.name}: not read again after the change: {e}")
    events.user("identity.provider_updated", f"directory {p.name} changed", obj=p.name, data={"enabled": p.enabled})
    return _provider_read(p, accounts)


@router.delete("/providers/{provider_id}", status_code=204)
async def delete_provider(provider_id: uuid.UUID, user: User = Depends(require_superuser()),
                          session: AsyncSession = Depends(get_session)):
    """The directory, its accounts and its access profiles; what they had
    open is closed first."""
    _refuse_support(user)
    p = await _get_provider(session, provider_id)
    await _refuse_linked(session, (await session.execute(
        select(IdentityAccount).where(IdentityAccount.provider_id == p.id))).scalars().all())
    await access.remove(session, await access.of_provider(session, p.id))
    rows = (await session.execute(
        select(IdentityAccount).where(IdentityAccount.provider_id == p.id))).scalars().all()
    await _delete_accounts(session, rows)
    await session.delete(p)
    await session.commit()
    events.user("identity.provider_deleted", f"directory {p.name} removed", obj=p.name, level="warning",
                data={"accounts": len(rows)})


@router.post("/providers/{provider_id}/check", response_model=ProviderRead)
async def check_provider(provider_id: uuid.UUID, _user: User = Depends(require_superuser()),
                         session: AsyncSession = Depends(get_session)):
    """Read every account of the directory again now."""
    p = await _get_provider(session, provider_id)
    try:
        await service.check(session, p)
        await access.sync(session, p)
    except DirectoryError as e:
        raise _bad_gateway(e)
    return _provider_read(p, (await service.count_accounts(session)).get(p.id, 0))


# --- Access profiles ------------------------------------------------------------------
# Superuser: they decide who gets in, and with what

@router.get("/profiles", response_model=List[ProfileRead])
async def list_profiles(_user: User = Depends(require_superuser()), session: AsyncSession = Depends(get_session)):
    return await access.read(session)


@router.get("/profiles/resources")
async def profile_resources(_user: User = Depends(require_superuser()), session: AsyncSession = Depends(get_session)):
    """What the active modules can give."""
    return await access.resources(session)


@router.post("/profiles/preview")
async def preview_profile(data: ProfileMembers, _user: User = Depends(require_superuser()),
                          session: AsyncSession = Depends(get_session)):
    """How many people are in these groups now."""
    return await access.preview(session, data)


async def _get_profile(session: AsyncSession, profile_id: uuid.UUID) -> AccessProfile:
    p = await session.get(AccessProfile, profile_id)
    if p is None:
        raise HTTPException(404, "Profilo non trovato")
    return p


def _describe(p: AccessProfile) -> dict:
    return {"groups": ", ".join(g["name"] or g["subject"] for g in p.groups)[:300],
            "grants": ", ".join(f"{g['module']}/{g['resource']}" for g in p.grants)[:300]}


@router.post("/profiles", response_model=ProfileRead, status_code=201)
async def create_profile(data: ProfileWrite, user: User = Depends(require_superuser()),
                         session: AsyncSession = Depends(get_session)):
    """Saved now; people and modules follow in the background (`syncing`)."""
    _refuse_support(user)
    p = await access.save(session, data)
    events.user("identity.profile_created", f"access profile {p.name} created", obj=p.name, level="warning",
                data=_describe(p))
    return (await access.read(session, p.id))[0]


@router.put("/profiles/{profile_id}", response_model=ProfileRead)
async def update_profile(profile_id: uuid.UUID, data: ProfileWrite, user: User = Depends(require_superuser()),
                         session: AsyncSession = Depends(get_session)):
    _refuse_support(user)
    p = await access.save(session, data, await _get_profile(session, profile_id))
    events.user("identity.profile_updated", f"access profile {p.name} changed", obj=p.name, level="warning",
                data=_describe(p))
    return (await access.read(session, p.id))[0]


@router.delete("/profiles/{profile_id}", status_code=204)
async def delete_profile(profile_id: uuid.UUID, user: User = Depends(require_superuser()),
                         session: AsyncSession = Depends(get_session)):
    """Its people lose what it gave them."""
    _refuse_support(user)
    p = await _get_profile(session, profile_id)
    name = p.name
    await access.remove(session, [p])
    events.user("identity.profile_deleted", f"access profile {name} removed", obj=name, level="warning")


# --- Directory picker ---------------------------------------------------------------

@router.get("/sources", response_model=List[SourceRead])
async def sources(_user: User = Depends(require_permission("users.view")),
                  session: AsyncSession = Depends(get_session)):
    return await api.sources(session)


@router.get("/directory/users")
async def directory_users(provider_id: uuid.UUID, q: str = "", group: Optional[uuid.UUID] = None,
                          _user: User = Depends(require_permission("users.manage")),
                          session: AsyncSession = Depends(get_session)):
    return await api.search_users(session, provider_id, q, group)


@router.get("/directory/groups")
async def directory_groups(provider_id: uuid.UUID, q: str = "",
                           _user: User = Depends(require_permission("users.manage")),
                           session: AsyncSession = Depends(get_session)):
    return await api.search_groups(session, provider_id, q)


# --- People ---------------------------------------------------------------------------

async def _get_account(session: AsyncSession, account_id: uuid.UUID) -> IdentityAccount:
    a = await session.get(IdentityAccount, account_id)
    if a is None:
        raise HTTPException(404, "Account non trovato")
    return a


async def _panel_user(session: AsyncSession, account: IdentityAccount) -> Optional[User]:
    username = (await session.execute(
        select(User.username).where(User.identity_account_id == account.id))).scalar_one_or_none()
    return await auth.get_user_by_username(session, username) if username else None


async def _may_change(session: AsyncSession, actor: User, account: IdentityAccount) -> Optional[User]:
    """Nobody acts on a person whose panel user holds more than they do."""
    from core.auth.router import _assert_can_manage_target
    _refuse_support(actor)
    target = await _panel_user(session, account)
    if target is not None:
        if target.id == actor.id:
            raise HTTPException(400, "Non puoi modificare il tuo stesso account")
        _assert_can_manage_target(actor, target)
    return target


@router.get("/accounts", response_model=List[AccountRead])
async def list_accounts(q: str = "", _user: User = Depends(require_permission("users.view")),
                        session: AsyncSession = Depends(get_session)):
    return await api.list_accounts(session, q)


@router.post("/accounts/import", response_model=List[AccountRead], status_code=201)
async def import_accounts(data: ImportRequest, user: User = Depends(require_permission("users.manage")),
                          session: AsyncSession = Depends(get_session)):
    _refuse_support(user)
    out = await api.import_accounts(session, data)
    events.user("identity.imported", f"{len(out)} people added from {out[0].provider}", obj=out[0].provider,
                data={"accounts": ",".join(a.login for a in out)[:300]})
    return out


async def _hash(password: str) -> str:
    ok, msg = auth.validate_password_strength(password)
    if not ok:
        raise HTTPException(400, msg)
    return await asyncio.to_thread(auth.get_password_hash, password)


@router.post("/accounts", response_model=AccountRead, status_code=201)
async def create_local_account(data: LocalAccountCreate, user: User = Depends(require_permission("users.manage")),
                               session: AsyncSession = Depends(get_session)):
    """A local person: a name and a password kept here (no panel access)."""
    _refuse_support(user)
    taken = (await session.execute(select(IdentityAccount.id).where(
        IdentityAccount.provider_id.is_(None), IdentityAccount.subject == data.login.lower()))).first()
    if taken:
        raise HTTPException(409, f"Esiste già un account locale '{data.login}'")
    a = IdentityAccount(subject=data.login.lower(), login=data.login, display_name=data.display_name or data.login,
                        email=data.email, password_hash=await _hash(data.password))
    session.add(a)
    await session.commit()
    events.user("identity.created", f"local account {a.login} created", obj=a.login)
    return (await service.read_accounts(session, [a]))[0]


@router.patch("/accounts/{account_id}", response_model=AccountRead)
async def update_account(account_id: uuid.UUID, data: AccountUpdate,
                         user: User = Depends(require_permission("users.manage")),
                         session: AsyncSession = Depends(get_session)):
    """Block or allow a person here; password and names of a local one."""
    a = await _get_account(session, account_id)
    await _may_change(session, user, a)
    changes = data.model_dump(exclude_unset=True)
    if a.provider_id is not None and set(changes) - {"enabled"}:
        raise HTTPException(400, "Nome e password di questo account si cambiano nella directory")
    close = None
    if data.enabled is not None and data.enabled != a.enabled:
        a.enabled = data.enabled
        close = None if data.enabled else "blocked"
    if data.password:
        a.password_hash = await _hash(data.password)
        close = close or "password changed"
    if "display_name" in changes:
        a.display_name = data.display_name or a.login
    if "email" in changes:
        a.email = data.email
    session.add(a)
    await session.commit()
    if close:
        await service.close_sessions(session, [a], close)
    events.user("identity.updated", f"account {a.login} changed", obj=a.login,
                data={"fields": ",".join(sorted(changes))})
    return (await service.read_accounts(session, [a]))[0]


async def _delete_accounts(session: AsyncSession, accounts) -> None:
    """Close, then delete: a module finds what to close by the account's id."""
    accounts = list(accounts)
    if not accounts:
        return
    await _refuse_linked(session, accounts)
    if not await service.close_sessions(session, accounts, "deleted"):
        raise HTTPException(503, "Le sessioni aperte non sono state chiuse: riprovare tra poco")
    for a in accounts:
        await session.delete(a)
    await session.commit()


async def _refuse_linked(session: AsyncSession, accounts) -> None:
    linked = [a.login for a in accounts if await _panel_user(session, a)]
    if linked:
        raise HTTPException(409, "Hanno accesso al pannello, eliminare prima il loro utente: "
                                 + ", ".join(linked[:10]))


@router.delete("/accounts/{account_id}", status_code=204)
async def delete_account(account_id: uuid.UUID, user: User = Depends(require_permission("users.manage")),
                         session: AsyncSession = Depends(get_session)):
    a = await _get_account(session, account_id)
    await _may_change(session, user, a)
    names = (await session.execute(select(AccessProfile.name).join(
        AccessMember, AccessMember.profile_id == AccessProfile.id)
        .where(AccessMember.account_id == a.id))).scalars().all()
    if names:
        raise HTTPException(409, f"Fa parte del profilo di accesso {', '.join(names)} e tornerebbe da solo: toglierlo dal "
                                 "gruppo nella directory, oppure bloccarlo")
    await _delete_accounts(session, [a])
    events.user("identity.deleted", f"account {a.login} removed", obj=a.login, level="warning")


@router.post("/accounts/{account_id}/check", response_model=AccountRead)
async def check_account(account_id: uuid.UUID, _user: User = Depends(require_permission("users.manage")),
                        session: AsyncSession = Depends(get_session)):
    """Read one person again from the directory now."""
    a = await _get_account(session, account_id)
    provider = await service.provider_of(session, a)
    if provider is None:
        raise HTTPException(400, "Account locale: non c'è una directory da leggere")
    try:
        await service.check(session, provider, [a])
    except DirectoryError as e:
        raise _bad_gateway(e)
    return (await service.read_accounts(session, [a]))[0]


@router.post("/accounts/{account_id}/totp")
async def new_totp(account_id: uuid.UUID, response: Response, user: User = Depends(require_permission("users.manage")),
                   session: AsyncSession = Depends(get_session)):
    """New one-time codes for a person: {"secret", "qr"}, shown only now. The
    old ones stop working and the open sessions are closed."""
    a = await _get_account(session, account_id)
    await _may_change(session, user, a)
    shown = await totp.renew(session, a)
    await service.close_sessions(session, [a], "new one-time codes")
    events.user("identity.totp_created", f"new one-time codes for {a.login}", obj=a.login, level="warning")
    response.headers["Cache-Control"] = "no-store"
    return shown


@router.delete("/accounts/{account_id}/totp", status_code=204)
async def remove_totp(account_id: uuid.UUID, user: User = Depends(require_permission("users.manage")),
                      session: AsyncSession = Depends(get_session)):
    """The phone was lost: set up again from the next download link."""
    a = await _get_account(session, account_id)
    await _may_change(session, user, a)
    await totp.remove(session, a)
    await service.close_sessions(session, [a], "one-time codes removed")
    events.user("identity.totp_removed", f"one-time codes of {a.login} removed", obj=a.login, level="warning")


@router.post("/accounts/{account_id}/panel", response_model=AccountRead, status_code=201)
async def give_panel_access(account_id: uuid.UUID, data: PanelAccessRequest,
                            user: User = Depends(require_permission("users.manage")),
                            session: AsyncSession = Depends(get_session)):
    """A panel user for a person of the directory, with no permission yet:
    they are given in the user editor, under its rules. Never joined to a user
    that already exists: whoever holds that name in the directory would get it."""
    _refuse_support(user)
    a = await _get_account(session, account_id)
    if a.provider_id is None:
        raise HTTPException(400, "Per un accesso locale al pannello creare un utente")
    if await _panel_user(session, a):
        raise HTTPException(409, "Ha già accesso al pannello")
    try:
        new = await auth.create_directory_user(session, a, data.username, data.totp_enforced)
        await session.commit()
    except ValueError as e:
        raise HTTPException(400, str(e))
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "Nome utente o accesso già esistente")
    events.user("users.created", f"user {new.username} created for {a.login}", obj=new.username,
                data={"directory": a.login})
    return (await service.read_accounts(session, [a]))[0]
