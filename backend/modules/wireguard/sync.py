"""
WireGuard through madmind (MADMIN 2.20.0): the desired interfaces, built
from the database, go to madmind as one `wg_apply` (links, keys, peers,
addresses, routes and DNS over netlink). No wg-quick, no file under
/etc/wireguard, no `wg` command.

Desired = every instance with enabled=True. Every value is checked again
here (a row may come from a restored archive): an instance that fails is
left out and reported, a client that fails is left out of its instance.
madmind keeps the last set and applies it again when it starts, so the
tunnels come up at boot before the backend.
"""
import asyncio
import ipaddress
import logging
import re
import socket
import time
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core import vault
from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole set
_lock = asyncio.Lock()
# A peer whose last handshake is younger than this counts as connected
CONNECTED_WITHIN = 180


class WgSyncError(Exception):
    """madmind did not take the set (not running, refused)."""


# --- Keys ----------------------------------------------------------------------
# Generated and sealed by madmind (2.26.0): the backend stores only blobs
# (core.vault), madmind opens them in wg_apply / wg_client_config.

async def generate_keypair(kind: str = "wg_private") -> tuple[str, str]:
    """(sealed private key, public key); kind wg_client for a client's."""
    sealed, public = await vault.generate(kind)
    return sealed, public


async def generate_psk() -> str:
    return (await vault.generate("wg_psk"))[0]


_KEY_LINE = re.compile(r"^\s*(PrivateKey|PresharedKey)\s*=.*$", re.IGNORECASE | re.MULTILINE)


def strip_keys(config_text: str) -> str:
    """An imported profile without its keys (they are kept sealed)."""
    return _KEY_LINE.sub("", config_text or "")


async def seal_existing(session: AsyncSession) -> int:
    """Rows written before 2.26.0 (or restored from such an archive): their
    plain keys sealed, the keys taken out of imported profiles. Returns how
    many values were sealed; commits when any row changed."""
    from .models import WgClient, WgInstance

    changed = 0
    for inst in (await session.execute(select(WgInstance))).scalars().all():
        for field, kind in (("private_key", "wg_private"), ("upstream_preshared_key", "wg_psk")):
            value = getattr(inst, field)
            if vault.plain(value):
                setattr(inst, field, await vault.seal(kind, value.strip()))
                changed += 1
        if inst.imported_config and _KEY_LINE.search(inst.imported_config):
            inst.imported_config = strip_keys(inst.imported_config)
            changed += 1
    for c in (await session.execute(select(WgClient))).scalars().all():
        for field, kind in (("private_key", "wg_client"), ("preshared_key", "wg_psk")):
            value = getattr(c, field)
            if vault.plain(value):
                setattr(c, field, await vault.seal(kind, value.strip()))
                changed += 1
    if changed:
        await session.commit()
        logger.info(f"WireGuard: {changed} secret(s) sealed by madmind")
    return changed


# --- Spec ----------------------------------------------------------------------

def _nets(value) -> list[str]:
    """IP networks from a comma-separated string or a list, normalized."""
    items = value.split(",") if isinstance(value, str) else list(value or [])
    return [str(ipaddress.ip_network(str(i).strip(), strict=False)) for i in items if str(i).strip()]


def _routes(allowed: list[str], own: list[str]) -> list[str]:
    """Routes through the tunnel for the allowed IPs, as wg-quick adds them:
    those inside the interface's own prefix are already routed there."""
    own_nets = [ipaddress.ip_interface(a).network for a in own]
    out: list[str] = []
    for a in allowed:
        n = ipaddress.ip_network(a)
        if any(n.version == o.version and n.subnet_of(o) for o in own_nets):
            continue
        if a not in out:
            out.append(a)
    return out


def server_spec(instance, clients, key_id: str) -> dict:
    """The interface of a server instance: its address (first host of the
    subnet), port, a peer per client (its tunnel IP plus its remote LANs).
    Keys are blobs sealed under madmind's key `key_id`."""
    from .service import check_wg_interface, check_wg_key

    name = check_wg_interface(instance.interface)
    port = int(instance.port)
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid WireGuard port {port}")
    network = ipaddress.ip_network(instance.subnet, strict=False)
    address = f"{next(network.hosts())}/{network.prefixlen}"
    peers = []
    for c in clients:
        try:
            peer = {
                "public_key": check_wg_key(c.public_key),
                "allowed_ips": _nets([c.allocated_ip] + list(c.remote_lans or [])),
            }
            if c.preshared_key:
                peer["preshared_key"] = vault.check(c.preshared_key, "wg_psk", key_id)
        except (ValueError, TypeError) as e:
            logger.error(f"WireGuard client {getattr(c, 'name', '?')!r} of {name} left out: {e}")
            continue
        peers.append(peer)
    allowed = [a for p in peers for a in p["allowed_ips"]]
    return {
        "name": name,
        "private_key": vault.check(instance.private_key, "wg_private", key_id),
        "listen_port": port,
        "addresses": [address],
        "peers": peers,
        "routes": _routes(allowed, [address]),
    }


def split_endpoint(value: str) -> tuple[str, int]:
    """("host", port) from host:port or [v6]:port."""
    host, sep, port = (value or "").strip().rpartition(":")
    if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid endpoint {value!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


async def resolve_endpoint(value: str) -> str:
    """host:port with the host resolved (IPv4 first, as wg does), for madmind."""
    from core.validation import check_endpoint

    host, port = split_endpoint(value)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        check_endpoint(host)
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        if not infos:
            raise ValueError(f"{host}: no address")
        infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
        ip = ipaddress.ip_address(infos[0][4][0])
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def _imported_dns(instance) -> list[str]:
    """DNS servers of an imported profile (search domains are left out)."""
    from .service import WireGuardService

    if not instance.imported_config:
        return []
    dns = WireGuardService.parse_imported_wg(instance.imported_config).get("dns") or ""
    out = []
    for item in dns.split(","):
        try:
            out.append(str(ipaddress.ip_address(item.strip())))
        except ValueError:
            continue
    return out[:8]


async def client_spec(instance, key_id: str) -> dict:
    """The interface of a client instance (MADMIN as a peer of an upstream
    server): the imported profile's address, DNS and peer."""
    from .service import check_wg_interface, check_wg_key

    name = check_wg_interface(instance.interface)
    addresses = [str(ipaddress.ip_interface(instance.subnet))] if instance.subnet else []
    allowed = _nets(instance.upstream_allowed_ips or "")
    peer = {
        "public_key": check_wg_key(instance.upstream_public_key),
        "allowed_ips": allowed,
        "keepalive": max(1, min(int(instance.persistent_keepalive or 25), 65535)),
    }
    if instance.upstream_preshared_key:
        peer["preshared_key"] = vault.check(instance.upstream_preshared_key, "wg_psk", key_id)
    if instance.upstream_endpoint:
        peer["endpoint"] = await resolve_endpoint(instance.upstream_endpoint)
    return {
        "name": name,
        "private_key": vault.check(instance.private_key, "wg_private", key_id),
        "addresses": addresses,
        "peers": [peer],
        "routes": _routes(allowed, addresses),
        "dns": _imported_dns(instance),
    }


async def desired(session: AsyncSession, up: Optional[str] = None,
                  down: Optional[str] = None) -> tuple[list[dict], dict[str, str]]:
    """(interfaces, {instance id: why it was left out}). `up`/`down` take one
    instance as enabled/disabled whatever the database says (start, stop)."""
    from .models import WgClient, WgInstance

    rows = (await session.execute(select(WgInstance).order_by(WgInstance.created_at, WgInstance.id))).scalars().all()
    key_id = await vault.key_id() if rows else ""
    interfaces: list[dict] = []
    skipped: dict[str, str] = {}
    for inst in rows:
        wanted = inst.enabled
        if inst.id == up:
            wanted = True
        if inst.id == down:
            wanted = False
        if not wanted:
            continue
        try:
            if inst.direction == "client":
                spec = await client_spec(inst, key_id)
            else:
                clients = (await session.execute(
                    select(WgClient).where(WgClient.instance_id == inst.id)
                    .order_by(WgClient.created_at, WgClient.id))).scalars().all()
                spec = server_spec(inst, clients, key_id)
        except (ValueError, TypeError, StopIteration, OSError) as e:
            logger.error(f"WireGuard instance {inst.id!r} left out: {e}")
            skipped[inst.id] = str(e)
            continue
        if any(i["name"] == spec["name"] for i in interfaces):
            skipped[inst.id] = f"interface {spec['name']} used twice"
            continue
        interfaces.append(spec)
    return interfaces, skipped


async def apply(session: AsyncSession, up: Optional[str] = None, down: Optional[str] = None) -> dict:
    """Send the desired set to madmind. Returns madmind's reply with
    `skipped` added; WgSyncError when madmind does not take it."""
    async with _lock:
        try:
            interfaces, skipped = await desired(session, up=up, down=down)
            reply = await get_client().call("wg_apply", {"interfaces": interfaces}, timeout=60.0)
        except (MadmindError, vault.VaultError) as e:
            raise WgSyncError(str(e)) from e
    for err in reply.get("errors", []):
        logger.error(f"WireGuard {err.get('interface')}: {err.get('error')}")
    reply["skipped"] = skipped
    return reply


def failed(reply: dict, interface: str) -> Optional[str]:
    """Why `interface` was not brought in line, or None."""
    for err in reply.get("errors", []):
        if err.get("interface") in (interface, "*"):
            return err.get("error") or "errore"
    return None


async def status() -> dict[str, dict]:
    """The live interfaces by name ({} when madmind does not answer)."""
    try:
        reply = await get_client().call("wg_status")
    except MadmindError as e:
        logger.warning(f"WireGuard status: {e}")
        return {}
    return {i["name"]: i for i in reply.get("interfaces", [])}


def peer_status(iface: Optional[dict]) -> dict[str, dict]:
    """The peers of an interface by public key, in the shape the views use."""
    from datetime import datetime, timezone

    out: dict[str, dict] = {}
    now = int(time.time())
    for p in (iface or {}).get("peers", []):
        hs = int(p.get("last_handshake") or 0)
        out[p["public_key"]] = {
            "endpoint": p.get("endpoint"),
            "allowed_ips": ", ".join(p.get("allowed_ips", [])),
            "latest_handshake": hs,
            "last_seen": datetime.fromtimestamp(hs, tz=timezone.utc).isoformat() if hs else None,
            "is_connected": hs > 0 and now - hs < CONNECTED_WITHIN,
            "rx_bytes": int(p.get("rx_bytes") or 0),
            "tx_bytes": int(p.get("tx_bytes") or 0),
        }
    return out


def upstream_status(iface: Optional[dict]) -> dict:
    """The upstream peer of a client instance."""
    for p in peer_status(iface).values():
        return {
            "state": "connected" if p["is_connected"] else "disconnected",
            "connected": p["is_connected"],
            "endpoint": p["endpoint"],
            "last_handshake": p["latest_handshake"],
            "rx_bytes": p["rx_bytes"],
            "tx_bytes": p["tx_bytes"],
        }
    return {"state": "unknown", "connected": False, "endpoint": None,
            "last_handshake": 0, "rx_bytes": 0, "tx_bytes": 0}


def _marker():
    from pathlib import Path
    from config import get_settings
    return Path(get_settings().data_dir) / "wireguard" / "madmind"


async def migrate_from_wg_quick(interfaces: list[str]) -> None:
    """Once, on an instance upgraded from wg-quick (before 2.20.0): madmind
    takes each interface it brought up down through it (its routes, rules and
    nft table with it), so it starts from free names. The old .conf files
    stay under /etc/wireguard: a rollback to the previous release uses them."""
    from core.madmind.modules import module_task

    marker = _marker()
    if marker.exists():
        return
    if interfaces and not await module_task("wireguard", "migrate", interfaces):
        return   # tried again at the next start
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("WireGuard interfaces are madmind's (wg_apply)\n")
    except OSError as e:
        logger.warning(f"WireGuard: {marker}: {e}")


async def settle_nat_lan(session: AsyncSession) -> int:
    """nat_lan of the instances from before 2.32.0 (core.firewall.ir_vpn):
    clients with overrides or remote LANs had a NAT of their own, LANs included."""
    from core.firewall import ir_vpn
    from core.network.utils import get_default_interface
    from modules.wireguard.models import WgClient, WgInstance
    from modules.wireguard.service import WireGuardService

    async def client_nat(inst) -> bool:
        clients = (await session.execute(select(WgClient).where(WgClient.instance_id == inst.id))).scalars().all()
        return any(c.remote_lans or WireGuardService.get_effective_client_config(c, inst)["has_overrides"]
                   for c in clients)

    return await ir_vpn.settle_nat_lan(session, WgInstance, client_nat, get_default_interface() or "eth0")
