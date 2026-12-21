"""
DNS through madmind (MADMIN 2.23.0): the desired configuration of BIND9,
built from the database, goes to madmind as one `dns_apply`. madmind writes
named.conf.options, named.conf.local and the zone files from typed values,
checks them with named-checkconf / named-checkzone before they replace the
files named reads, and starts, reloads or stops named (previous files put
back when named does not take the new ones). `dns_check` runs the same
checks without changing anything: a record is refused before it is
committed. The backend writes no BIND file and runs no systemctl.

Desired = the settings, every enabled zone and its records; named runs when
`service_enabled`. Every value is checked again here (a row may come from a
restored archive): a zone that fails is left out, a record that fails is left
out of its zone, both logged. madmind keeps the last configuration and
applies it again when it starts, so named comes up at boot without the
backend.
"""
import asyncio
import ipaddress
import json
import logging
import re
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole configuration
_lock = asyncio.Lock()
_MODES = ("recursive", "forward_only", "non_recursive")
_ACL_KEYWORDS = ("any", "none", "localhost", "localnets")
_LABEL = r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}"
_ZONE_RE = re.compile(rf"{_LABEL}(\.{_LABEL})*")


def _host_ok(value: str) -> bool:
    return len(value) <= 253 and bool(_ZONE_RE.fullmatch(value))
_MAX_TTL = 2_147_483_647


class DnsSyncError(Exception):
    """madmind did not take the configuration (not running, refused)."""


# --- Spec -----------------------------------------------------------------------

def _json_list(value) -> list:
    if not value:
        return []
    items = json.loads(value) if isinstance(value, str) else value
    if not isinstance(items, list):
        raise ValueError("not a list")
    return items


def _ips(value, field: str) -> list[str]:
    """The IP addresses of a stored JSON list; others are logged and dropped."""
    try:
        items = _json_list(value)
    except (TypeError, ValueError):
        logger.error(f"DNS {field}: not a JSON list, ignored")
        return []
    out = []
    for item in items:
        try:
            out.append(str(ipaddress.ip_address(str(item).strip())))
        except ValueError:
            logger.error(f"DNS {field} {item!r} skipped: not an IP address")
    if len(out) > 16:
        logger.error(f"DNS {field}: only the first 16 are used")
    return out[:16]


def acl(value) -> list[str]:
    """allow-query elements: keywords, addresses or networks (separated by
    ';', ',' or spaces); anything else falls back to localnets."""
    items = [e for e in re.split(r"[;, ]+", str(value or "")) if e]
    out = []
    for e in items:
        neg, bare = ("!", e[1:]) if e.startswith("!") else ("", e)
        if bare in _ACL_KEYWORDS:
            out.append(neg + bare)
            continue
        try:
            net = ipaddress.ip_network(bare, strict=False)
        except ValueError:
            logger.error(f"DNS allow_query {value!r} not usable, using localnets")
            return ["localnets"]
        out.append(neg + (str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)))
    return out or ["localnets"]


_IFNAME = re.compile(r"[A-Za-z0-9._@][A-Za-z0-9._@-]{0,14}")


def listen_spec(interfaces) -> tuple[list[str], list[str]]:
    """(listen, listen_interfaces) for madmind. The interfaces go by name:
    madmind reads their IPv4 addresses itself and follows them as they come
    and go (wg0 started after named, DHCP renewal). A chosen interface with
    no address never widens listening: named stays on 127.0.0.1. A stored
    value that is not a list of names listens on 127.0.0.1 only."""
    try:
        names = _json_list(interfaces)
    except (TypeError, ValueError):
        logger.error("DNS listen_interfaces: not a JSON list, listening on 127.0.0.1 only")
        return ["127.0.0.1"], []
    good = []
    for name in names:
        if isinstance(name, str) and _IFNAME.fullmatch(name) and name not in good:
            good.append(name)
        else:
            logger.error(f"DNS listen_interfaces {name!r} skipped: not an interface name")
    if names and not good:
        return ["127.0.0.1"], []
    return [], good[:64]


def options_spec(settings) -> dict:
    mode = settings.mode if settings.mode in _MODES else "recursive"
    listen, interfaces = listen_spec(settings.listen_interfaces)
    return {
        "mode": mode,
        "listen": listen,
        "listen_interfaces": interfaces,
        "allow_query": acl(settings.allow_query or "localnets"),
        "forwarders": _ips(settings.system_forwarders, "system forwarder"),
        "dnssec_validation": bool(settings.dnssec_validation),
    }


def _seconds(value, field: str, default: int) -> int:
    n = default if value is None else int(value)
    if not 0 <= n <= _MAX_TTL:
        raise ValueError(f"{field}: out of range")
    return n


def record_spec(r) -> dict:
    """A record as madmind takes it (ValueError when it is not acceptable;
    madmind checks the value against the type again)."""
    from .service import dns_service

    ok, msg = dns_service.validate_record(r.record_type, r.name, r.value)
    if not ok:
        raise ValueError(msg)
    if len(r.name) > 254:
        raise ValueError("name too long")
    value = str(r.value)
    if r.record_type == "TXT":
        # madmind refuses every control character, C1 included
        if any(0x7f <= ord(c) <= 0x9f for c in value):
            raise ValueError("control character in the text")
    elif r.record_type in ("A", "AAAA"):
        value = str(ipaddress.ip_address(value.strip()))
    else:
        value = value.strip().rstrip(".")
    spec = {"name": r.name, "type": r.record_type, "value": value}
    if r.ttl is not None:
        spec["ttl"] = _seconds(r.ttl, "ttl", 0)
    for field in ("priority", "weight", "port"):
        v = getattr(r, field, None)
        if v is not None:
            if not 0 <= int(v) <= 65535:
                raise ValueError(f"{field}: out of range")
            spec[field] = int(v)
    return spec


def authority_spec(zone, name: str) -> dict:
    """SOA names and name servers of a master zone, as stored (absent: the
    default). Glue outside the zone is dropped and logged: madmind refuses
    it and would refuse the whole set."""
    from .models import in_zone
    out = {}
    for field in ("soa_mname", "soa_rname"):
        value = getattr(zone, field, None)
        if value:
            if _host_ok(str(value).rstrip(".")):
                out[field] = str(value).rstrip(".")
            else:
                logger.error(f"DNS zone {name}: {field} {value!r} not valid, default used")
    try:
        servers = _json_list(getattr(zone, "nameservers", None))
    except (TypeError, ValueError):
        logger.error(f"DNS zone {name}: nameservers not a JSON list, default used")
        servers = []
    nameservers, seen = [], set()
    for ns in servers[:13]:
        host = str((ns or {}).get("name") or "").rstrip(".") if isinstance(ns, dict) else ""
        if not _host_ok(host) or host.lower() in seen:
            logger.error(f"DNS zone {name}: name server {ns!r} skipped")
            continue
        seen.add(host.lower())
        entry = {"name": host}
        for key, kind in (("ipv4", ipaddress.IPv4Address), ("ipv6", ipaddress.IPv6Address)):
            if ns.get(key):
                try:
                    entry[key] = str(kind(str(ns[key])))
                except ValueError:
                    logger.error(f"DNS zone {name}: {key} of {host} not valid, left out")
        if ("ipv4" in entry or "ipv6" in entry) and not in_zone(host, name):
            logger.error(f"DNS zone {name}: {host} is outside the zone, its addresses left out")
            entry = {"name": host}
        nameservers.append(entry)
    if nameservers:
        out["nameservers"] = nameservers
    return out


def zone_spec(zone, records) -> dict:
    """A zone as madmind takes it (ValueError when the zone is not
    acceptable; a bad record is left out and logged)."""
    name = str(zone.name or "").rstrip(".")
    if len(name) > 253 or not _ZONE_RE.fullmatch(name):
        raise ValueError(f"invalid zone name {zone.name!r}")
    kind = zone.zone_type
    if kind not in ("master", "forward", "stub"):
        raise ValueError(f"zone type {kind!r}")
    spec = {
        "name": name,
        "kind": kind,
        "ttl_default": _seconds(zone.ttl_default, "ttl_default", 3600),
        "soa_refresh": _seconds(zone.soa_refresh, "soa_refresh", 3600),
        "soa_retry": _seconds(zone.soa_retry, "soa_retry", 600),
        "soa_expire": _seconds(zone.soa_expire, "soa_expire", 604800),
        "soa_minimum": _seconds(zone.soa_minimum, "soa_minimum", 86400),
    }
    if kind == "master":
        recs = []
        for r in records:
            try:
                recs.append(record_spec(r))
            except (ValueError, TypeError) as e:
                logger.error(f"DNS record {r.name!r} {r.record_type} in {name} skipped: {e}")
        spec["records"] = recs
        spec.update(authority_spec(zone, name))
    else:
        servers = _ips(zone.forward_servers, f"server of {name}")
        if not servers:
            raise ValueError("no server")
        spec["servers"] = servers
    return spec


async def desired(session: AsyncSession, running: Optional[bool] = None,
                  restart: bool = False) -> tuple[dict, dict[str, str]]:
    """(configuration, {zone name: why it was left out}). `running` overrides
    the stored desired state (start, stop)."""
    from .models import DnsRecord, DnsSettings, DnsZone

    # read only: a check runs inside the caller's open transaction
    settings = (await session.execute(select(DnsSettings).limit(1))).scalars().first() or DnsSettings()
    zones = (await session.execute(
        select(DnsZone).where(DnsZone.enabled == True).order_by(DnsZone.name)  # noqa: E712
    )).scalars().all()
    records = (await session.execute(
        select(DnsRecord).order_by(DnsRecord.name, DnsRecord.id)
    )).scalars().all()
    by_zone: dict = {}
    for r in records:
        by_zone.setdefault(r.zone_id, []).append(r)
    specs, skipped, seen = [], {}, set()
    for z in zones:
        try:
            spec = zone_spec(z, by_zone.get(z.id, []))
        except (ValueError, TypeError) as e:
            logger.error(f"DNS zone {z.name!r} left out: {e}")
            skipped[str(z.name)] = str(e)
            continue
        if spec["name"].lower() in seen:
            skipped[str(z.name)] = "zone twice"
            continue
        seen.add(spec["name"].lower())
        specs.append(spec)
    config = {
        "running": settings.service_enabled if running is None else running,
        "restart": restart,
        "options": options_spec(settings),
        "zones": specs,
    }
    return config, skipped


async def apply(session: AsyncSession, running: Optional[bool] = None, restart: bool = False) -> dict:
    """Send the configuration to madmind. Returns madmind's reply with
    `skipped` added (`error` set when it was refused or named did not take
    it); DnsSyncError when madmind does not answer or refuses the request."""
    async with _lock:
        config, skipped = await desired(session, running=running, restart=restart)
        try:
            reply = await get_client().call("dns_apply", config, timeout=300.0)
        except MadmindError as e:
            raise DnsSyncError(str(e)) from e
    if reply.get("error"):
        logger.error(f"DNS: {reply['error']}")
    reply["skipped"] = skipped
    return reply


async def check(session: AsyncSession) -> list[str]:
    """What named-checkconf / named-checkzone refuse in the configuration
    as the session sees it (flushed, uncommitted changes included)."""
    config, _ = await desired(session)
    try:
        reply = await get_client().call("dns_check", config, timeout=120.0)
    except MadmindError as e:
        raise DnsSyncError(str(e)) from e
    return list(reply.get("errors", []))


def message(reply: Optional[dict], ok: str = "Configurazione applicata") -> tuple[bool, str]:
    """(applied, message) of an apply reply, for the views."""
    if reply is None:
        return False, "madmind non raggiungibile"
    if reply.get("error"):
        return False, str(reply["error"])
    return True, ok


async def status() -> dict:
    """named's state ({'active': False, 'state': 'unknown'} when madmind does not answer)."""
    try:
        return await get_client().call("dns_status", timeout=30)
    except MadmindError as e:
        logger.warning(f"DNS status: {e}")
        return {"active": False, "state": "unknown"}
