"""
Reverse proxy through madmind (MADMIN 2.25.0): the desired configuration of
the dedicated nginx instance, built from the database, goes to madmind as one
`proxy_apply`. madmind writes nginx.conf, the ACME catch-all, one vhost per
enabled host, one snippet and one htpasswd file per access list from typed
values, checks them with `nginx -t` on a copy before they replace the files
nginx reads, and starts, reloads or stops nginx-revproxy (previous files put
back when nginx does not take the new ones). `proxy_check` runs the same
check without changing anything: a host nginx would refuse is refused before
it is committed. The backend writes no nginx file and runs no nginx command.

The instance around it (unit, log rotation, directories, certbot's hook) is
set up and removed by `module_task`; certbot runs in madmind too, from the
host's id and domains (`proxy_certificate`, 2.35.0).

Desired = every enabled host and every access list; the instance runs unless
the module is blocked by a port conflict. Every value is checked again here
as madmind checks it (a row may come from a restored archive): a bad domain,
user or rule is left out, a host without a usable domain or whose access list
was left out is left out (never served without its protection), a custom
configuration that fails the check is dropped; all logged. madmind keeps the
last set and applies it again when it starts.
"""
import asyncio
import ipaddress
import logging
import re
import unicodedata
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from sqlmodel import select

from core.madmind.client import MadmindError, get_client
from core.timeutil import UTC, as_utc, utcnow

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole configuration
_lock = asyncio.Lock()

# madmind-api/src/revproxy.rs
MAX_HOSTS = 1000
MAX_DOMAINS = 100
MAX_ACCESS_LISTS = 1000
MAX_USERS = 1000
MAX_RULES = 1000

# As certbot does with its own
RENEW_BEFORE_DAYS = 30

_LABEL = re.compile(r"[a-z0-9-]{1,63}")
_NAME_CHARS = re.compile(r"[A-Za-z0-9._-]+")


class ProxySyncError(Exception):
    """madmind did not take the configuration (not running, refused)."""


# --- Values (as madmind-api checks them) ---------------------------------------------

def domain_ok(d: str) -> bool:
    labels = d.split(".")
    return (0 < len(d) <= 253 and len(labels) >= 2
            and all(_LABEL.fullmatch(lab) and not lab.startswith("-") and not lab.endswith("-")
                    for lab in labels)
            and len(labels[-1]) >= 2 and labels[-1].isascii() and labels[-1].isalpha())


def forward_host_ok(h: str) -> bool:
    if "%" not in h:
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            pass
    return 0 < len(h) <= 253 and bool(_NAME_CHARS.fullmatch(h))


def subject(value: str) -> str:
    """An allow/deny subject in its canonical form (ValueError when it is
    not an address or a network)."""
    v = str(value or "").strip()
    if "%" in v:
        raise ValueError("scoped address")
    net = ipaddress.ip_network(v, strict=False)
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _control(c: str) -> bool:
    return unicodedata.category(c) == "Cc"


def list_name(name: str) -> str:
    """An access list's name as it may go into nginx's realm and comment."""
    out = "".join("_" if _control(c) or c in '"\\$' else c for c in str(name or ""))[:100]
    return out or "access-list"


def htpasswd_field_ok(s: str) -> bool:
    return 0 < len(s.encode()) <= 255 and not any(_control(c) or c == ":" for c in s)


# --- Spec -----------------------------------------------------------------------------

def acl_spec(acl) -> dict:
    users = []
    for a in acl.auths:
        if htpasswd_field_ok(a.username or "") and htpasswd_field_ok(a.password_hash or ""):
            users.append({"username": a.username, "hash": a.password_hash})
        else:
            logger.error(f"Reverse proxy access list {acl.name!r}: user {a.username!r} skipped")
    rules = []
    for r in sorted(acl.rules, key=lambda r: r.order):
        try:
            if r.action not in ("allow", "deny"):
                raise ValueError(f"action {r.action!r}")
            rules.append({"action": r.action, "subject": subject(r.subject)})
        except ValueError as e:
            logger.error(f"Reverse proxy access list {acl.name!r}: rule {r.subject!r} skipped: {e}")
    for what, items, top in (("users", users, MAX_USERS), ("rules", rules, MAX_RULES)):
        if len(items) > top:
            logger.error(f"Reverse proxy access list {acl.name!r}: only the first {top} {what} are used")
            del items[top:]
    return {
        "id": str(acl.id),
        "name": list_name(acl.name),
        "satisfy_any": bool(acl.satisfy_any),
        "pass_auth": bool(acl.pass_auth_to_upstream),
        "users": users,
        "rules": rules,
    }


def host_spec(host, lists: set) -> dict:
    """A host as madmind takes it (ValueError when it is not acceptable)."""
    from .service import normalize_domain, safe_custom_nginx_config

    domains = []
    for d in host.domains:
        nd = normalize_domain(d.domain)
        if domain_ok(nd) and nd not in domains:
            domains.append(nd)
        else:
            logger.error(f"Reverse proxy host {host.name!r}: domain {d.domain!r} skipped")
    if not domains:
        raise ValueError("no valid domain")
    if len(domains) > MAX_DOMAINS:
        logger.error(f"Reverse proxy host {host.name!r}: only the first {MAX_DOMAINS} domains are used")
        domains = domains[:MAX_DOMAINS]
    if host.forward_scheme not in ("http", "https"):
        raise ValueError(f"scheme {host.forward_scheme!r}")
    forward = str(host.forward_host or "").strip()
    if not forward_host_ok(forward):
        raise ValueError(f"upstream {host.forward_host!r}")
    port = int(host.forward_port or 0)
    if not 1 <= port <= 65535:
        raise ValueError(f"port {host.forward_port!r}")
    spec = {
        "id": str(host.id),
        "domains": domains,
        "scheme": host.forward_scheme,
        "forward_host": forward,
        "forward_port": port,
        "certificate": bool(host.certificate and host.certificate.cert_path),
        "force_https": bool(host.force_https),
        "http2": bool(host.http2_support),
        "block_exploits": bool(host.block_exploits),
        "caching": bool(host.caching_enabled),
        "websockets": bool(host.websockets_support),
        "custom": safe_custom_nginx_config(host.custom_nginx_config, host.name),
    }
    if host.access_list_id is not None:
        acl = str(host.access_list_id)
        if acl not in lists:
            # never served without the protection it was given
            raise ValueError("its access list is not available")
        spec["access_list"] = acl
    return spec


async def desired(session: AsyncSession, running: Optional[bool] = None) -> tuple[dict, dict[str, str]]:
    """(configuration, {host name: why it was left out}). The instance runs
    unless the module is blocked (port conflict) or `running` says otherwise."""
    from .models import RevproxyAccessList, RevproxyHost
    from .service import is_blocked

    # read only: a check runs inside the caller's open transaction. The rows
    # are read again from the database (populate_existing): a host the caller
    # already holds would keep the relations it was loaded with, and miss the
    # certificate just issued
    acls = (await session.execute(
        select(RevproxyAccessList).order_by(RevproxyAccessList.name).options(
            selectinload(RevproxyAccessList.auths), selectinload(RevproxyAccessList.rules))
        .execution_options(populate_existing=True)
    )).scalars().all()
    hosts = (await session.execute(
        select(RevproxyHost).where(RevproxyHost.enabled == True).order_by(RevproxyHost.name)  # noqa: E712
        .options(selectinload(RevproxyHost.domains), selectinload(RevproxyHost.certificate))
        .execution_options(populate_existing=True)
    )).scalars().all()
    lists = [acl_spec(a) for a in acls]
    if len(lists) > MAX_ACCESS_LISTS:
        logger.error(f"Reverse proxy: only the first {MAX_ACCESS_LISTS} access lists are used")
        lists = lists[:MAX_ACCESS_LISTS]
    ids = {a["id"] for a in lists}
    specs, skipped = [], {}
    for h in hosts:
        try:
            specs.append(host_spec(h, ids))
        except (ValueError, TypeError) as e:
            logger.error(f"Reverse proxy host {h.name!r} left out: {e}")
            skipped[str(h.name)] = str(e)
    if len(specs) > MAX_HOSTS:
        logger.error(f"Reverse proxy: only the first {MAX_HOSTS} hosts are served")
        specs = specs[:MAX_HOSTS]
    if running is None:
        running = not is_blocked()[0]
    return {"running": running, "hosts": specs, "access_lists": lists}, skipped


async def apply(session: AsyncSession, running: Optional[bool] = None) -> dict:
    """Send the configuration to madmind. Returns madmind's reply with
    `skipped` added (`error` set when nginx refused it); ProxySyncError when
    madmind does not answer or refuses the request."""
    async with _lock:
        config, skipped = await desired(session, running=running)
        try:
            reply = await get_client().call("proxy_apply", config, timeout=300.0)
        except MadmindError as e:
            raise ProxySyncError(str(e)) from e
    if reply.get("error"):
        logger.error(f"Reverse proxy: {reply['error']}")
    for h in reply.get("without_certificate") or []:
        logger.warning(f"Reverse proxy host {h}: certificate files missing, served over HTTP only")
    reply["skipped"] = skipped
    return reply


async def apply_empty() -> dict:
    """Stop the instance and remove its configuration (module disabled)."""
    async with _lock:
        try:
            return await get_client().call("proxy_apply", {"running": False, "hosts": [], "access_lists": []},
                                           timeout=300.0)
        except MadmindError as e:
            raise ProxySyncError(str(e)) from e


async def check(session: AsyncSession) -> list[str]:
    """What `nginx -t` refuses in the configuration as the session sees it
    (flushed, uncommitted changes included)."""
    config, _ = await desired(session)
    try:
        reply = await get_client().call("proxy_check", config, timeout=120.0)
    except MadmindError as e:
        raise ProxySyncError(str(e)) from e
    return list(reply.get("errors", []))


def message(reply: Optional[dict], ok: str = "Configurazione applicata") -> tuple[bool, str]:
    """(applied, message) of an apply reply, for the views."""
    if reply is None:
        return False, "madmind non raggiungibile"
    if reply.get("error"):
        return False, str(reply["error"])
    return True, ok


# --- Certificates and ports --------------------------------------------------------------

def certificate_files(host_id) -> tuple[str, str]:
    """(certificate, key) of a host: certbot's lineage is `madmin-<host id>`
    (madmind serves one restored from a backup until there is one)."""
    live = f"/etc/letsencrypt/live/madmin-{host_id}"
    return f"{live}/fullchain.pem", f"{live}/privkey.pem"


def _time(unix: Optional[int]) -> Optional[datetime]:
    return None if unix is None else datetime.fromtimestamp(unix, UTC)


async def issue_certificate(host_id, domains: list[str]) -> Optional[datetime]:
    """Get a host's certificate, or extend it to `domains`; when it ends.
    ProxySyncError with certbot's words when it was refused."""
    try:
        reply = await get_client().call("proxy_certificate", {
            "change": "issue", "host": str(host_id), "domains": list(dict.fromkeys(domains))}, timeout=400.0)
    except MadmindError as e:
        raise ProxySyncError(str(e)) from e
    return _time(reply.get("expires_at"))


async def issue(session: AsyncSession, host) -> "RevproxyCertificate":   # noqa: F821
    """Get the certificate of a host (its domains and row loaded) and record
    it; committed, not applied. ProxySyncError when certbot refused."""
    from .models import RevproxyCertificate

    names = [d.domain for d in host.domains]
    expires_at = await issue_certificate(host.id, names)
    cert = host.certificate
    if cert is None:
        cert = RevproxyCertificate(host_id=host.id, provider="letsencrypt", domain=names[0], auto_renew=True)
        session.add(cert)
    cert.provider = "letsencrypt"
    cert.domain, cert.san_domains = names[0], names[1:]
    cert.cert_path, cert.key_path = certificate_files(host.id)
    cert.issued_at, cert.expires_at = utcnow(), expires_at
    cert.last_renewal_status = "issued"
    await session.commit()
    await session.refresh(cert)
    return cert


async def revoke_certificate(host_id) -> Optional[str]:
    """Revoke and delete a host's certificate. Returns why it was deleted
    without being revoked (an expired one cannot be), None when it was."""
    try:
        reply = await get_client().call("proxy_certificate", {"change": "revoke", "host": str(host_id)},
                                        timeout=600.0)
    except MadmindError as e:
        raise ProxySyncError(str(e)) from e
    if reply.get("warning"):
        logger.warning(f"Reverse proxy host {host_id}: certificate deleted but not revoked: {reply['warning']}")
    return reply.get("warning")


async def certificates() -> list[dict]:
    """[{host, expires_at, renewed}] as they are on disk."""
    try:
        return (await get_client().call("proxy_certificates", timeout=30.0)).get("certificates", [])
    except MadmindError as e:
        logger.warning(f"Reverse proxy certificates not read: {e}")
        return []


async def renew_restored(session: AsyncSession) -> int:
    """Certbot knows nothing of a certificate that came from a backup of
    another machine: it is asked for again here when it is close to its end.
    Returns how many were issued."""
    from .models import RevproxyHost

    soon = utcnow() + timedelta(days=RENEW_BEFORE_DAYS)
    due = {c["host"] for c in await certificates() if not c.get("renewed", True) and _time(c["expires_at"]) < soon}
    if not due:
        return 0
    hosts = (await session.execute(
        select(RevproxyHost).where(RevproxyHost.enabled == True)  # noqa: E712
        .options(selectinload(RevproxyHost.domains), selectinload(RevproxyHost.certificate))
    )).scalars().all()
    # plain values first: a commit expires the rows of the others
    due_hosts = [h for h in hosts if str(h.id) in due and h.certificate and h.domains]
    issued = 0
    for h in due_hosts:
        name = h.name
        try:
            await issue(session, h)
            issued += 1
            logger.info(f"Reverse proxy host {name!r}: certificate restored from a backup issued again")
        except ProxySyncError as e:
            logger.error(f"Reverse proxy host {name!r}: certificate not renewed: {e}")
    if issued:
        try:
            await apply(session)
        except ProxySyncError as e:
            logger.error(f"Reverse proxy: renewed certificates not applied: {e}")
    return issued


async def refresh_expiry(session: AsyncSession) -> int:
    """The end of each certificate as it is on disk: certbot renews them on
    its own timer. Returns how many rows changed (committed)."""
    from .models import RevproxyCertificate

    ends = {c["host"]: _time(c["expires_at"]) for c in await certificates()}
    changed = 0
    for cert in (await session.execute(select(RevproxyCertificate))).scalars().all():
        end = ends.get(str(cert.host_id))
        if end and as_utc(cert.expires_at) != end:
            cert.expires_at = end
            changed += 1
    if changed:
        await session.commit()
    return changed


async def listeners() -> dict:
    """What else holds ports 80 and 443: {"nginx": [{port, by}], "processes": [...]}."""
    try:
        return await get_client().call("proxy_preflight", timeout=60.0)
    except MadmindError as e:
        raise ProxySyncError(str(e)) from e


async def status() -> dict:
    """nginx-revproxy's state ({'active': False, 'state': 'unknown'} when
    madmind does not answer)."""
    try:
        return await get_client().call("proxy_status", timeout=30)
    except MadmindError as e:
        logger.warning(f"Reverse proxy status: {e}")
        return {"active": False, "state": "unknown"}
