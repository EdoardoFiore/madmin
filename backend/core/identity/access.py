"""
Access profiles: what the members of some directory groups get in the modules.

A profile names groups of one directory and grants: a resource of a module
(an OpenVPN server), a role in it (one of its firewall groups) and options.
At every check the groups are read again, nested ones included, and each
module is told the whole result with its `identity_access_hook`:

    async def resources(session) -> dict    what can be granted, for the editor
    async def sync(session, grants) -> dict {resource: error}; makes its own
                                            rows match, raises to be called again

The module gets everything every time and works out the difference, so a run
that was missed is made up by the next one. A directory that does not answer
changes nothing; a group that is gone has no members.
"""
import logging
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.concurrency import resource_lock, spawn_background
from core.timeutil import utcnow

from . import service
from .ldap_client import Directory, DirectoryError
from .models import (
    AccessMember, AccessProfile, GrantWrite, IdentityAccount, IdentityProvider, ProfileMembers, ProfileRead,
    ProfileWrite,
)

logger = logging.getLogger(__name__)

MAX_MEMBERS = 2000
LOCK = "identity:access"

# Profiles being brought in line after a change, for the interface
_syncing: set = set()
# A module has to be told (again): also once after a start
_pending = True


@dataclass
class Grant:
    """One person on one resource, all their profiles together."""
    account_id: uuid.UUID
    login: str
    email: Optional[str]
    ok: bool  # the account may sign in: nothing new is made for one that may not
    resource: str
    roles: set = field(default_factory=set)
    options: Dict[str, bool] = field(default_factory=dict)


# --- Members --------------------------------------------------------------------------

def _read_groups(groups: List[str]):
    def read(d: Directory) -> dict:
        return {g: d.members(g, MAX_MEMBERS) for g in groups}
    return read


async def sync(session: AsyncSession, provider: IdentityProvider) -> bool:
    """Read the groups of a directory's profiles and give the modules the
    result. False when a module could not follow: called again by the checks
    (`retry`). Commits."""
    async with resource_lock(LOCK):
        profiles = (await session.execute(
            select(AccessProfile).where(AccessProfile.provider_id == provider.id)
            .order_by(AccessProfile.name))).scalars().all()
        if not profiles:
            return True
        wanted = sorted({g["subject"] for p in profiles for g in p.groups})
        read = await service.ask(session, provider, _read_groups(wanted))
        errors: Dict[uuid.UUID, List[str]] = {p.id: [] for p in profiles}
        for p in profiles:
            people: dict = {}
            for g in p.groups:
                members = read[g["subject"]]
                if members is None:
                    errors[p.id].append(f"gruppo {g['name'] or g['subject']} non trovato nella directory")
                people.update(members or {})
            if len(people) > MAX_MEMBERS:
                errors[p.id].append(f"più di {MAX_MEMBERS} persone: elenco non aggiornato")
                continue
            await _set_members(session, provider, p, people)
        return await _give(session, errors)


async def _set_members(session: AsyncSession, provider: IdentityProvider, profile: AccessProfile,
                       people: dict) -> None:
    """The profile's rows as the directory says; accounts made for who is new."""
    known = {a.subject: a for a in (await session.execute(select(IdentityAccount).where(
        IdentityAccount.provider_id == provider.id))).scalars().all()}
    was = set((await session.execute(select(AccessMember.account_id).where(
        AccessMember.profile_id == profile.id))).scalars().all())
    now, names = set(), []
    for subject, person in people.items():
        account = known.get(subject)
        if account is None:
            if person.state != "ok":
                continue
            account = IdentityAccount(provider_id=provider.id, subject=subject, login=person.login)
            service.refresh(account, person)
            session.add(account)
        now.add(account.id)
        if account.id not in was:
            names.append(account.login)
    await session.flush()
    gone = was - now
    if gone:
        await session.execute(delete(AccessMember).where(
            AccessMember.profile_id == profile.id, AccessMember.account_id.in_(gone)))
    for account_id in now - was:
        session.add(AccessMember(profile_id=profile.id, account_id=account_id))
    profile.last_sync = utcnow()
    session.add(profile)
    await session.commit()
    left = [a.login for a in known.values() if a.id in gone]
    for kind, logins, level in (("identity.access_given", names, "info"),
                                ("identity.access_removed", left, "warning")):
        if logins:
            from core.events import service as events
            who = ", ".join(sorted(logins)[:20]) + ("…" if len(logins) > 20 else "")
            events.system(kind, f"{profile.name}: {len(logins)} people ({who})", level=level, obj=profile.name,
                          data={"count": len(logins), "accounts": who})


# --- Modules --------------------------------------------------------------------------

async def _grants(session: AsyncSession) -> Dict[str, List[Grant]]:
    """{module: what everybody has in it}, of every directory."""
    rows = (await session.execute(
        select(AccessProfile, IdentityAccount).join(AccessMember, AccessMember.profile_id == AccessProfile.id)
        .join(IdentityAccount, IdentityAccount.id == AccessMember.account_id)
        .order_by(IdentityAccount.login))).all()
    out: Dict[str, Dict[tuple, Grant]] = {}
    for profile, a in rows:
        for g in profile.grants:
            grant = out.setdefault(g["module"], {}).setdefault((a.id, g["resource"]), Grant(
                account_id=a.id, login=a.login, email=a.email, ok=a.enabled and a.directory_state == "ok",
                resource=g["resource"]))
            if g.get("role"):
                grant.roles.add(g["role"])
            for name, on in (g.get("options") or {}).items():
                grant.options[name] = grant.options.get(name, False) or bool(on)
    return {module: list(grants.values()) for module, grants in out.items()}


async def _give(session: AsyncSession, errors: Optional[Dict[uuid.UUID, List[str]]] = None) -> bool:
    """Tell the modules, and keep on each profile what did not work: `errors`
    from reading the groups, for the profiles just read. The lock is held."""
    global _pending
    from core.modules.loader import module_loader
    results = await module_loader.run_access_hooks(session, await _grants(session))
    _pending = any(r is None for r in results.values())
    for p in (await session.execute(select(AccessProfile))).scalars().all():
        if errors is not None and p.id not in errors:
            continue
        found = list((errors or {}).get(p.id, []))
        for g in p.grants:
            result = results.get(g["module"]) or {}  # None: the module failed, said below
            if g["resource"] in result:
                found.append(result[g["resource"]])
        failed = sorted({g["module"] for g in p.grants if results.get(g["module"], {}) is None})
        found += [f"{module}: accessi non aggiornati, nuovo tentativo tra poco" for module in failed]
        if errors is not None or found:
            p.last_error = "; ".join(dict.fromkeys(found))[:500] or None
            session.add(p)
    await session.commit()
    return not _pending


async def give(session: AsyncSession) -> bool:
    """The modules again, with the members already known."""
    async with resource_lock(LOCK):
        return await _give(session)


async def retry(session: AsyncSession) -> None:
    if _pending:
        await give(session)


def give_soon() -> None:
    """After a change in a module that the profiles have a say in."""
    async def run() -> None:
        from core.database import async_session_maker
        async with async_session_maker() as session:
            await give(session)
    spawn_background(run(), "identity-access")


def sync_soon(provider_id: uuid.UUID, profile_id: uuid.UUID) -> None:
    """After a change of a profile: many people take a while."""
    async def run() -> None:
        from core.database import async_session_maker
        try:
            async with async_session_maker() as session:
                provider = await session.get(IdentityProvider, provider_id)
                if provider is not None and provider.enabled:
                    await sync(session, provider)
        except DirectoryError:
            pass  # on the provider; read again at the next check
        finally:
            _syncing.discard(profile_id)
    _syncing.add(profile_id)
    spawn_background(run(), "identity-access")


async def resources(session: AsyncSession) -> List[dict]:
    """What the active modules can give: [{"module", "title", "items", ...}]."""
    from core.modules.loader import module_loader
    return await module_loader.collect_access_resources(session)


# --- Called by modules (core.identity.api) ------------------------------------------------

async def granted(session: AsyncSession, account_id: Optional[uuid.UUID], module: str, resource: str) -> bool:
    """Whether a profile gives this person this resource."""
    if account_id is None:
        return False
    rows = (await session.execute(select(AccessProfile.grants).join(
        AccessMember, AccessMember.profile_id == AccessProfile.id)
        .where(AccessMember.account_id == account_id))).scalars().all()
    return any(g["module"] == module and g["resource"] == resource for grants in rows for g in grants)


async def users_of(session: AsyncSession, module: str, resource: str) -> List[str]:
    """Names of the profiles that give a resource."""
    rows = (await session.execute(select(AccessProfile.name, AccessProfile.grants))).all()
    return sorted(name for name, grants in rows
                  if any(g["module"] == module and g["resource"] == resource for g in grants))


async def forget(session: AsyncSession, module: str, resource: Optional[str] = None,
                 role: Optional[str] = None) -> None:
    """A resource, a role of it or a whole module was deleted: a new one with the same id
    must not be given to the people of the old one. Commits."""
    for p in (await session.execute(select(AccessProfile))).scalars().all():
        kept = []
        for g in p.grants:
            if g["module"] == module and resource in (None, g["resource"]):
                if role is None:
                    continue
                if g.get("role") == role:
                    g = {**g, "role": None}
            kept.append(g)
        if kept != p.grants:
            p.grants = kept
            session.add(p)
    await session.commit()


# --- Profiles (router) --------------------------------------------------------------------

async def _check_grants(session: AsyncSession, grants: List[GrantWrite]) -> List[dict]:
    offered = {r["module"]: r for r in await resources(session)}
    out = []
    for g in grants:
        module = offered.get(g.module)
        item = next((i for i in (module or {}).get("items", []) if i["id"] == g.resource), None)
        if item is None:
            raise HTTPException(400, f"{g.module}: accesso non trovato: {g.resource}")
        if item.get("unavailable"):
            raise HTTPException(400, f"{item['name']}: non può essere assegnato a un gruppo")
        if g.role and g.role not in {r["id"] for r in item.get("roles", [])}:
            raise HTTPException(400, f"{item['name']}: gruppo non trovato: {g.role}")
        known = {o["id"] for o in module.get("options", [])}
        out.append({"module": g.module, "resource": g.resource, "role": g.role or None,
                    "options": {k: v for k, v in g.options.items() if k in known}})
    return out


async def save(session: AsyncSession, data: ProfileWrite, profile: Optional[AccessProfile] = None) -> AccessProfile:
    provider = await session.get(IdentityProvider, data.provider_id)
    if provider is None or not provider.enabled:
        raise HTTPException(404, "Directory non trovata o disattivata")
    if profile is not None and profile.provider_id != data.provider_id:
        raise HTTPException(400, "La directory di un profilo non si cambia")
    taken = (await session.execute(select(AccessProfile.id).where(
        func.lower(AccessProfile.name) == data.name.lower()))).scalars().all()
    if any(i != (profile.id if profile else None) for i in taken):
        raise HTTPException(409, f"Esiste già un profilo '{data.name}'")
    grants = await _check_grants(session, data.grants)
    async with resource_lock(LOCK):
        if profile is None:
            profile = AccessProfile(provider_id=data.provider_id, name=data.name)
        profile.name = data.name
        profile.groups = [{"subject": str(g.subject), "name": g.name} for g in data.groups]
        profile.grants = grants
        session.add(profile)
        await session.commit()
    sync_soon(provider.id, profile.id)
    return profile


async def remove(session: AsyncSession, profiles: List[AccessProfile]) -> bool:
    """Delete profiles and take away what they gave. False when a module
    could not follow yet: it is told again."""
    if not profiles:
        return True
    async with resource_lock(LOCK):
        ids = [p.id for p in profiles]
        await session.execute(delete(AccessMember).where(AccessMember.profile_id.in_(ids)))
        await session.execute(delete(AccessProfile).where(AccessProfile.id.in_(ids)))
        await session.commit()
        return await _give(session)


async def preview(session: AsyncSession, data: ProfileMembers) -> dict:
    """Who a profile with these groups would reach now."""
    provider = await session.get(IdentityProvider, data.provider_id)
    if provider is None or not provider.enabled:
        raise HTTPException(404, "Directory non trovata o disattivata")
    try:
        read = await service.ask(session, provider, _read_groups([str(g.subject) for g in data.groups]))
    except DirectoryError as e:
        raise HTTPException(502, f"La directory non risponde: {e}")
    people: dict = {}
    for members in read.values():
        people.update(members or {})
    active = sorted((p for p in people.values() if p.state == "ok"), key=lambda p: p.display_name.casefold())
    return {"count": len(active), "inactive": len(people) - len(active), "too_many": len(people) > MAX_MEMBERS,
            "no_email": sum(1 for p in active if not p.email), "names": [p.display_name for p in active[:10]]}


async def read(session: AsyncSession, only: Optional[uuid.UUID] = None) -> List[ProfileRead]:
    query = select(AccessProfile, IdentityProvider.name).join(
        IdentityProvider, IdentityProvider.id == AccessProfile.provider_id).order_by(AccessProfile.name)
    if only:
        query = query.where(AccessProfile.id == only)
    counts = dict((await session.execute(select(AccessMember.profile_id, func.count()).group_by(
        AccessMember.profile_id))).all())
    return [ProfileRead(**p.model_dump(exclude={"created_at"}), provider=name, members=counts.get(p.id, 0),
                        syncing=p.id in _syncing)
            for p, name in (await session.execute(query)).all()]


async def of_provider(session: AsyncSession, provider_id: uuid.UUID) -> List[AccessProfile]:
    return list((await session.execute(
        select(AccessProfile).where(AccessProfile.provider_id == provider_id))).scalars().all())
