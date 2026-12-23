"""
Servers given to the members of a directory's groups (2.58.0): the core's
access profiles say who may use which server and in which firewall groups,
this makes the rows match.

- Who is given a server and has no client on it gets one. Who has one, even
  revoked, gets no other: a revocation stays.
- All the clients of that person on the server follow the profile from then on
  (`managed`), the ones made by hand included: leaving the group closes them all.
- Who is no longer given it has the clients suspended: refused at the login,
  the open session closed. Nothing is deleted, so coming back needs no new
  profile file.
- Memberships of firewall groups that come from a profile are marked; the ones
  made by hand are not touched.

Only servers with user name and password: there every login and renewal asks
the backend, with the certificate alone nobody would stop a suspended client.
"""
import logging
import re
from typing import Dict, List

from sqlalchemy import delete, select

from core.concurrency import resource_lock, spawn_background
from core.events import service as events
from core.identity.api import Grant

from . import delivery, pki, sync as ovpnsync
from .models import OvpnClient, OvpnGroup, OvpnGroupMember, OvpnInstance
from .service import openvpn_service

logger = logging.getLogger(__name__)

# Clients made and not yet sent to madmind (it did not answer)
_unapplied = False


def clients_lock(instance_id: str):
    """Held from choosing a client's address and name to storing them."""
    return resource_lock(f"openvpn:clients:{instance_id}")


def client_name(login: str, taken: set) -> str:
    """A name for a person's client, from their login. `taken`: lower case."""
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", login).strip("-.")[:56] or "utente"
    name, n = base, 2
    while name.lower() in taken:
        name, n = f"{base}-{n}", n + 1
    return name


async def new_client(session, instance: OvpnInstance, name: str, account_id, **fields) -> OvpnClient:
    """A client with its address and certificate, added and flushed. ValueError
    or PkiError when it cannot be made. The caller holds `clients_lock`."""
    client = OvpnClient(instance_id=instance.id, name=name, account_id=account_id,
                        allocated_ip=await openvpn_service.allocate_client_ip(session, instance), **fields)
    await pki.issue_client(instance, client, instance.cert_duration_days)
    session.add(client)
    await session.flush()
    return client


async def resources(session) -> dict:
    """The servers and their firewall groups, for the editor of the profiles
    (texts: keys of this module's translations)."""
    groups: Dict[str, List[dict]] = {}
    for g in (await session.execute(select(OvpnGroup).order_by(OvpnGroup.order, OvpnGroup.name))).scalars().all():
        groups.setdefault(g.instance_id, []).append({"id": g.id, "name": g.name})
    servers = (await session.execute(
        select(OvpnInstance).where(OvpnInstance.direction == "server").order_by(OvpnInstance.name))).scalars().all()
    return {
        "title": "openvpn.access.title",
        "role": "openvpn.firewallGroup",
        "options": [{"id": "notify", "label": "openvpn.access.notify", "hint": "openvpn.access.notifyHint"}],
        "items": [{"id": i.id, "name": i.name, "roles": groups.get(i.id, []),
                   "unavailable": None if i.auth_mode != "cert" else "openvpn.access.needsPassword"} for i in servers],
    }


async def sync(session, grants: List[Grant]) -> dict:
    """Make the clients match. {instance: what did not work}; raises when it
    has to be called again (madmind does not answer)."""
    global _unapplied
    errors: Dict[str, str] = {}
    by_instance: Dict[str, List[Grant]] = {}
    for g in grants:
        by_instance.setdefault(g.resource, []).append(g)
    servers = (await session.execute(
        select(OvpnInstance).where(OvpnInstance.direction == "server"))).scalars().all()
    letters, no_pki = [], None
    for instance in servers:
        async with clients_lock(instance.id):
            made, why = await _sync_instance(session, instance, by_instance.get(instance.id, []))
        if isinstance(why, pki.PkiError):
            no_pki = why
        elif why:
            errors[instance.id] = f"{instance.name}: {why}"
        _unapplied = _unapplied or bool(made)
        letters += [(client.id, grant.email) for client, grant in made if grant.options.get("notify")]
    if letters:
        # on its own: a slow mail server must not hold up the checks
        spawn_background(_send(letters), "openvpn-links")
    # who is out first, whatever else does not work
    await _close_suspended(session)
    if _unapplied:
        await ovpnsync.apply(session)
        _unapplied = False
    if no_pki:
        raise no_pki
    return errors


async def _sync_instance(session, instance: OvpnInstance, grants: List[Grant]) -> tuple[list, object]:
    """([(new client, its grant)], None, a text, or the PkiError of madmind)."""
    if grants and instance.auth_mode == "cert":
        return [], "il server non chiede nome utente e password"
    wanted = {g.account_id: g for g in grants}
    clients = (await session.execute(
        select(OvpnClient).where(OvpnClient.instance_id == instance.id))).scalars().all()
    suspended = []
    for c in clients:
        given = c.account_id in wanted
        if given and (not c.managed or c.suspended):
            c.managed, c.suspended = True, False
            session.add(c)
        elif c.managed and not given and not c.suspended:
            c.suspended = True
            session.add(c)
            suspended.append(c.name)
    await session.commit()
    if suspended:
        events.system("openvpn.clients_suspended", f"{instance.name}: suspended {', '.join(suspended[:20])}",
                      level="warning", module="openvpn", obj=instance.id,
                      data={"instance": instance.id, "clients": ", ".join(suspended)[:300]})

    served = {c.account_id for c in clients}
    names = {c.name.lower() for c in clients}
    made, error = [], None
    for g in grants:
        if g.account_id in served or not g.ok:
            continue
        try:
            client = await new_client(session, instance, client_name(g.login, names), g.account_id, managed=True)
        except ValueError:
            error = "indirizzi della rete VPN esauriti: alcune persone sono senza client"
            break
        except pki.PkiError as e:
            logger.error(f"OpenVPN {instance.id}: no client for {g.login}: {e}")
            error = e
            break
        await session.commit()
        names.add(client.name.lower())
        made.append((client, g))
    if made:
        events.system("openvpn.clients_created", f"{instance.name}: {len(made)} clients from the access profiles",
                      module="openvpn", obj=instance.id,
                      data={"instance": instance.id, "clients": ", ".join(c.name for c, _ in made)[:300]})
    await _sync_groups(session, instance, list(clients) + [c for c, _ in made], wanted)
    return made, error


async def _sync_groups(session, instance: OvpnInstance, clients: list, wanted: dict) -> None:
    """The firewall groups that come from the profiles."""
    groups = set((await session.execute(
        select(OvpnGroup.id).where(OvpnGroup.instance_id == instance.id))).scalars().all())
    if not groups:
        return
    target = {(role, c.id) for c in clients if c.managed and not c.suspended and not c.revoked
              for role in wanted[c.account_id].roles & groups}
    there = {(m.group_id, m.client_id): m for m in (await session.execute(
        select(OvpnGroupMember).where(OvpnGroupMember.group_id.in_(groups)))).scalars().all()}
    for key, m in there.items():
        if m.managed and key not in target:
            await session.execute(delete(OvpnGroupMember).where(
                OvpnGroupMember.group_id == key[0], OvpnGroupMember.client_id == key[1]))
    for group_id, client_id in target - set(there):
        session.add(OvpnGroupMember(group_id=group_id, client_id=client_id, managed=True))
    await session.commit()


async def _close_suspended(session) -> None:
    """Sessions of suspended clients, the ones a previous run could not close too."""
    rows = (await session.execute(select(OvpnClient.instance_id, OvpnClient.name).join(
        OvpnInstance, OvpnInstance.id == OvpnClient.instance_id)
        .where(OvpnClient.suspended == True, OvpnInstance.enabled == True))).all()  # noqa: E712
    if not rows:
        return
    await ovpnsync.disconnect([(i, n) for i, n in rows], connected_only=True)


async def _send(letters: list) -> None:
    """The download link to who just got a client. One try each: who did not
    get it is in the event, the link is sent again from the client's row."""
    from core.database import async_session_maker
    failed, in_a_row = [], 0
    async with async_session_maker() as session:
        for client_id, email in letters:
            client = await session.get(OvpnClient, client_id)
            instance = await session.get(OvpnInstance, client.instance_id) if client else None
            if instance is None or client.suspended or client.revoked:
                continue
            why = "mail server not working" if email else "no email address"
            if email and in_a_row < 3:
                why = await delivery.try_send(session, instance, client, email, delivery.AUTOMATIC_TTL_HOURS)
                in_a_row = in_a_row + 1 if why else 0
            if why:
                failed.append(client.name)
                logger.warning(f"OpenVPN {instance.id}: link of {client.name} not sent: {why}")
    if failed:
        events.system("openvpn.links_not_sent", f"download link not sent to: {', '.join(failed[:20])}",
                      level="warning", module="openvpn", obj=failed[0],
                      data={"count": len(failed), "clients": ", ".join(failed)[:300]})
