"""
DHCP through madmind (MADMIN 2.24.0): the desired configuration of the DHCP
server, Kea DHCPv4, built from the database, goes to madmind as one
`dhcp_apply`. madmind writes kea-dhcp4.conf as JSON from typed values, has
the running Kea test it (`config-test`) before it replaces the file, then
reloads, starts or stops Kea; when Kea does not take it the previous file is
put back. Leases and state come from Kea's control socket through madmind
(`dhcp_leases`, `dhcp_status`). The backend writes no DHCP file and runs no
systemctl (isc-dhcp-server, deprecated in Ubuntu 26.04, is no longer used).

Desired = every enabled subnet with its pool, gateway, DNS, options and
reservations, plus the global options; Kea runs when `service_enabled`.
Every value is checked again here as madmind checks it (a row may come from
a restored archive or an older version): a subnet that fails is left out, a
reservation or option that fails is left out of its subnet, all logged.
madmind keeps the last configuration and applies it again when it starts, so
Kea comes up at boot without the backend.
"""
import asyncio
import ipaddress
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.madmind.client import MadmindError, get_client

from .models import HOST_DECL_RE, IFACE_RE, MAC_RE, check_ipv4_list, check_option, valid_domain

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole configuration
_lock = asyncio.Lock()
_MIN_LIFETIME, _MAX_LIFETIME = 60, 2_147_483_647
_MAX_OPTIONS, _MAX_SERVERS, _MAX_RESERVATIONS, _MAX_SUBNETS = 64, 8, 4096, 256
# options a subnet's own fields set
_OWN = ("routers", "domain-name-servers", "domain-name")


class DhcpSyncError(Exception):
    """madmind did not take the configuration (not running, refused)."""


# --- Units ----------------------------------------------------------------------

def migrate_units(force: bool = False) -> None:
    """isc-dhcp-server stopped and disabled, Kea's start at boot disabled
    (madmind starts Kea). Once (marker DATA_DIR/dhcp/madmind), or always
    with `force` (post_install). systemctl disable cannot run inside madmind's
    sandbox (it rewrites the SysV links): the backend does it."""
    import subprocess
    from config import get_settings

    marker = Path(get_settings().data_dir) / "dhcp" / "madmind"
    if marker.exists() and not force:
        return
    for args in (["disable", "--now", "isc-dhcp-server"], ["disable", "kea-dhcp4-server"]):
        try:
            r = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=120)
            if r.returncode != 0 and "not loaded" not in r.stderr and "does not exist" not in r.stderr:
                logger.warning(f"DHCP: systemctl {' '.join(args)}: {r.stderr.strip()}")
        except Exception as e:
            logger.warning(f"DHCP: systemctl {' '.join(args)}: {e}")
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("isc-dhcp-server disabled, Kea started by madmind\n")
    except OSError as e:
        logger.warning(f"DHCP: {marker}: {e}")


# --- Spec -----------------------------------------------------------------------

def kea_ids(subnets) -> dict:
    """A stable Kea subnet id for each row: leases refer to it, so it must not
    change when other subnets come and go. Derived from the UUID; a clash
    (rare) goes to the next free id, in creation order."""
    ids, used = {}, set()
    for s in sorted(subnets, key=lambda s: (s.created_at.timestamp() if s.created_at else 0.0, str(s.id))):
        n = int(s.id.hex[:8], 16) % 4_294_967_293 + 1
        while n in used:
            n = n % 4_294_967_293 + 1
        used.add(n)
        ids[s.id] = n
    return ids


def options_spec(options, scope: str, taken=()) -> list[dict]:
    """The usable options (Kea's form); bad and repeated ones are logged and left out."""
    out, names = [], set(taken)
    for o in options:
        try:
            data = check_option(o.option_name, o.option_value)
        except ValueError as e:
            logger.error(f"DHCP option {o.option_name!r} ({scope}) skipped: {e}")
            continue
        if o.option_name in names:
            logger.error(f"DHCP option {o.option_name!r} ({scope}) skipped: set twice")
            continue
        if len(out) >= _MAX_OPTIONS:
            logger.error(f"DHCP {scope}: only the first {_MAX_OPTIONS} options are used")
            break
        names.add(o.option_name)
        out.append({"name": o.option_name, "data": data})
    return out


def reservation_spec(h, net) -> dict:
    mac = str(h.mac_address or "").strip().lower()
    if not MAC_RE.fullmatch(mac):
        raise ValueError("invalid MAC address")
    if not HOST_DECL_RE.fullmatch(str(h.hostname or "")):
        raise ValueError("invalid host name")
    ip = ipaddress.IPv4Address(str(h.ip_address).strip())
    if ip not in net:
        raise ValueError(f"{ip} outside {net}")
    return {"hw_address": mac, "ip": str(ip), "hostname": h.hostname}


def subnet_spec(s, kea_id: int, hosts, options) -> dict:
    """A subnet as madmind takes it (ValueError when it is not acceptable;
    a bad reservation or option is left out and logged)."""
    net = ipaddress.IPv4Network(str(s.network).strip(), strict=False)
    if not 8 <= net.prefixlen <= 30:
        raise ValueError(f"network {net}: prefix length 8 to 30")
    if not IFACE_RE.fullmatch(str(s.interface or "")) or s.interface in (".", ".."):
        raise ValueError(f"invalid interface {s.interface!r}")
    start = ipaddress.IPv4Address(str(s.range_start).strip())
    end = ipaddress.IPv4Address(str(s.range_end).strip())
    if start not in net or end not in net or start > end:
        raise ValueError("pool outside the subnet or reversed")
    routers = [str(ipaddress.IPv4Address(str(s.gateway).strip()))] if s.gateway else []
    dns = check_ipv4_list(s.dns_servers, "dns_servers").split(", ") if s.dns_servers else []
    if len(dns) > _MAX_SERVERS:
        logger.error(f"DHCP subnet {s.name!r}: only the first {_MAX_SERVERS} DNS servers are used")
        dns = dns[:_MAX_SERVERS]
    domain = (s.domain_name or "").strip().rstrip(".") or None
    if domain and not valid_domain(domain):
        raise ValueError(f"invalid domain name {domain!r}")
    valid = int(s.lease_time)
    if not _MIN_LIFETIME <= valid <= _MAX_LIFETIME:
        raise ValueError("lease time out of range")
    # Kea needs valid <= max; dhcpd did not
    max_valid = min(max(int(s.max_lease_time or valid), valid), _MAX_LIFETIME)

    taken = [n for n, v in zip(_OWN, (routers, dns, domain)) if v]
    reservations, macs, ips = [], set(), set()
    for h in hosts:
        try:
            r = reservation_spec(h, net)
        except (ValueError, TypeError) as e:
            logger.error(f"DHCP reservation {h.hostname!r} in {s.name!r} skipped: {e}")
            continue
        if r["hw_address"] in macs or r["ip"] in ips:
            logger.error(f"DHCP reservation {h.hostname!r} in {s.name!r} skipped: MAC or IP reserved twice")
            continue
        if len(reservations) >= _MAX_RESERVATIONS:
            logger.error(f"DHCP subnet {s.name!r}: only the first {_MAX_RESERVATIONS} reservations are used")
            break
        macs.add(r["hw_address"])
        ips.add(r["ip"])
        reservations.append(r)

    return {
        "id": kea_id,
        "network": str(net.network_address),
        "prefix_len": net.prefixlen,
        "interface": s.interface,
        "pool_start": str(start),
        "pool_end": str(end),
        "routers": routers,
        "dns_servers": dns,
        **({"domain_name": domain} if domain else {}),
        "valid_lifetime": valid,
        "max_valid_lifetime": max_valid,
        "options": options_spec(options, f"subnet {s.name!r}", taken),
        "reservations": reservations,
    }


async def desired(session: AsyncSession, running: Optional[bool] = None,
                  restart: bool = False) -> tuple[dict, dict[str, str]]:
    """(configuration, {subnet name: why it was left out}). `running`
    overrides the stored desired state (start, stop)."""
    from .models import DhcpHost, DhcpOption, DhcpSettings, DhcpSubnet

    # read only: may run inside the caller's open transaction
    settings = (await session.execute(select(DhcpSettings).limit(1))).scalars().first() or DhcpSettings()
    all_subnets = (await session.execute(select(DhcpSubnet))).scalars().all()
    ids = kea_ids(all_subnets)
    hosts = (await session.execute(select(DhcpHost).order_by(DhcpHost.created_at, DhcpHost.id))).scalars().all()
    options = (await session.execute(select(DhcpOption).order_by(DhcpOption.id))).scalars().all()
    hosts_of, options_of, global_options = {}, {}, []
    for h in hosts:
        hosts_of.setdefault(h.subnet_id, []).append(h)
    for o in options:
        if o.subnet_id is None:
            global_options.append(o)
        else:
            options_of.setdefault(o.subnet_id, []).append(o)

    specs, skipped, nets = [], {}, set()
    enabled = sorted((s for s in all_subnets if s.enabled), key=lambda s: (str(s.name), str(s.id)))
    for s in enabled:
        try:
            spec = subnet_spec(s, ids[s.id], hosts_of.get(s.id, []), options_of.get(s.id, []))
        except (ValueError, TypeError) as e:
            logger.error(f"DHCP subnet {s.name!r} left out: {e}")
            skipped[str(s.name)] = str(e)
            continue
        key = (spec["network"], spec["prefix_len"])
        if key in nets:
            skipped[str(s.name)] = "subnet twice"
            continue
        if len(specs) >= _MAX_SUBNETS:
            skipped[str(s.name)] = "too many subnets"
            continue
        nets.add(key)
        specs.append(spec)
    config = {
        "running": settings.service_enabled if running is None else running,
        "restart": restart,
        "subnets": specs,
        "options": options_spec(global_options, "global"),
    }
    return config, skipped


async def apply(session: AsyncSession, running: Optional[bool] = None, restart: bool = False) -> dict:
    """Send the configuration to madmind. Returns madmind's reply with
    `skipped` added (`error` set when Kea did not take it); DhcpSyncError
    when madmind does not answer or refuses the request."""
    async with _lock:
        config, skipped = await desired(session, running=running, restart=restart)
        try:
            reply = await get_client().call("dhcp_apply", config, timeout=300.0)
        except MadmindError as e:
            raise DhcpSyncError(str(e)) from e
    if reply.get("error"):
        logger.error(f"DHCP: {reply['error']}")
    if reply.get("missing_interfaces"):
        logger.warning(f"DHCP: interfaces not present yet: {', '.join(reply['missing_interfaces'])}")
    reply["skipped"] = skipped
    return reply


async def render(session: AsyncSession) -> str:
    """kea-dhcp4.conf as madmind would write it."""
    config, _ = await desired(session)
    try:
        reply = await get_client().call("dhcp_render", config, timeout=60.0)
    except MadmindError as e:
        raise DhcpSyncError(str(e)) from e
    return reply.get("config", "")


def message(reply: Optional[dict], ok: str = "Configurazione applicata") -> tuple[bool, str]:
    """(applied, message) of an apply reply, for the views."""
    if reply is None:
        return False, "madmind non raggiungibile"
    if reply.get("error"):
        return False, str(reply["error"])
    return True, ok


async def status() -> dict:
    """Kea's state ({'active': False, 'state': 'unknown'} when madmind does not answer)."""
    try:
        return await get_client().call("dhcp_status", timeout=30)
    except MadmindError as e:
        logger.warning(f"DHCP status: {e}")
        return {"active": False, "state": "unknown"}


def _time(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y/%m/%d %H:%M:%S")


def lease_info(lease: dict, now: Optional[float] = None) -> dict:
    """A lease of Kea's in the form of the views (times in UTC, as before)."""
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    cltt, valid = int(lease.get("cltt") or 0), int(lease.get("valid_lifetime") or 0)
    state = {0: "active", 1: "declined"}.get(lease.get("state"), "expired")
    if state == "active" and cltt + valid < now:
        state = "expired"
    return {
        "ip_address": lease.get("ip", ""),
        "mac_address": lease.get("hw_address") or None,
        "hostname": lease.get("hostname") or None,
        "starts": _time(cltt) if cltt else None,
        "ends": _time(cltt + valid) if cltt else None,
        "state": state,
    }


async def leases() -> list[dict]:
    """Kea's active leases (empty when Kea or madmind does not answer)."""
    try:
        reply = await get_client().call("dhcp_leases", timeout=60)
    except MadmindError as e:
        logger.warning(f"DHCP leases: {e}")
        return []
    out = [lease_info(item) for item in reply.get("leases", [])]
    return [lease for lease in out if lease["state"] == "active"]


def in_network(items: list[dict], network: str) -> list[dict]:
    try:
        net = ipaddress.IPv4Network(network, strict=False)
    except ValueError:
        return []
    out = []
    for lease in items:
        try:
            if ipaddress.IPv4Address(lease["ip_address"]) in net:
                out.append(lease)
        except ValueError:
            continue
    return out
