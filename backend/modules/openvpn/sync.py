"""
OpenVPN through madmind (MADMIN 2.22.0): the desired instances, built from
the database, go to madmind as one `ovpn_apply`. madmind writes each
configuration from typed values (server: /etc/openvpn/server/<id>.conf and
its client-config-dir; client: /etc/openvpn/client/<id>.conf and the files
of the imported profile), starts, restarts (configuration changed) or stops
the openvpn-server@ / openvpn-client@ unit, and removes the instances of its
own no longer in the set. Status and disconnections go through madmind
(each instance's management socket). The backend writes no OpenVPN
configuration and runs no systemctl.

Desired = every instance in the database, running when enabled=True. Every
value is checked again here (a row may come from a restored archive): an
instance that fails is left out and reported, a client that fails is left
out of its server. madmind keeps the last set and applies it again when it
starts, so the instances come up at boot without the backend.

The PKI travels in the spec (2.27.0, made by madmind, `pki.py`): CA and
server certificate, CRL, and the server and tls-crypt-v2 keys still sealed;
madmind opens them and writes the files under /etc/openvpn/server/<id>/
(keys 0600). A changed certificate restarts the server; a changed CRL does
not (OpenVPN reads it at each connection).
"""
import asyncio
import ipaddress
import logging
import re
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core import vault
from core.madmind.client import MadmindError, get_client
from core.validation import check_client_name

from .service import OpenVPNService, check_instance_id, check_interface

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole set
_lock = asyncio.Lock()
# Set while a server asks for user name and password (auth.py waits for logins)
logins_wanted = asyncio.Event()
# OpenVPN pushes these when an instance has no DNS of its own (as before 2.22.0)
DEFAULT_DNS = ["8.8.8.8", "1.1.1.1"]
_TOKEN_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_HOST_RE = re.compile(r"[A-Za-z0-9.:-]{1,253}")
_PEM_MAX = 64 * 1024


class OvpnSyncError(Exception):
    """madmind did not take the set (not running, refused)."""


# --- Spec -----------------------------------------------------------------------

def _proto(value) -> str:
    p = str(value or "udp").lower().rstrip("46")
    if p not in ("udp", "tcp"):
        raise ValueError(f"protocol {value!r}")
    return p


def _token(value, field: str) -> str:
    s = str(value or "")
    if not _TOKEN_RE.fullmatch(s):
        raise ValueError(f"{field}: {s!r}")
    return s


def _v4net(value, field: str) -> str:
    net = ipaddress.ip_network(str(value).strip(), strict=False)
    if net.version != 4:
        raise ValueError(f"{field}: {value!r} is not IPv4")
    return str(net)


def _route_nets(routes) -> list[str]:
    """The networks of the instance's split-tunnel routes ({"network": ...} or a string)."""
    out = []
    for r in routes or []:
        value = r.get("network") if isinstance(r, dict) else r
        if value:
            out.append(_v4net(value, "routes"))
    return out


def revision(instance) -> str:
    """What the server reads outside its configuration: a change restarts it."""
    expiry = instance.server_cert_expiry
    return expiry.isoformat() if expiry else ""


def server_spec(instance, clients, key_id: str) -> dict:
    """The madmind instance of a server and its clients (ValueError when a
    value of the instance is not acceptable; a client that is not acceptable
    is left out and logged). The PKI comes from the row (2.27.0): keys
    sealed under madmind's key `key_id`."""
    check_instance_id(instance.id)
    if not (instance.ca_cert and instance.server_cert and instance.crl):
        raise ValueError("no PKI (not taken over from easy-rsa?)")
    pki = {
        "ca": _pem(instance.ca_cert, "ca_cert"),
        "cert": _pem(instance.server_cert, "server_cert"),
        "key": vault.check(instance.server_key, "ovpn_server_key", key_id),
        "tls_crypt_v2": vault.check(instance.tls_server_key, "ovpn_tls_server", key_id),
        "crl": _pem(instance.crl, "crl"),
    }
    check_interface(instance.interface)
    port = int(instance.port or 0)
    if not 1 <= port <= 65535:
        raise ValueError(f"port {instance.port!r}")
    subnet = ipaddress.ip_network(str(instance.subnet or ""), strict=False)
    if subnet.version != 4 or not 8 <= subnet.prefixlen <= 30:
        raise ValueError(f"subnet {instance.subnet!r}: IPv4, /8 to /30")

    dns = []
    for d in (instance.dns_servers if instance.dns_servers else DEFAULT_DNS):
        dns.append(str(ipaddress.ip_address(str(d).strip())))

    push = []
    if instance.tunnel_mode != "full":
        push += _route_nets(instance.routes)
    if instance.site_to_site:
        push += [_v4net(lan, "site_to_site_lans") for lan in instance.site_to_site_lans or []]

    ccds, routes = [], []
    for c in clients:
        if c.revoked or not c.allocated_ip:
            continue
        try:
            name = check_client_name(c.name)
            address = ipaddress.IPv4Address(str(c.allocated_ip).split("/")[0])
            if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
                raise ValueError(f"address {address} outside {subnet}")
            iroutes = [_v4net(lan, "remote_lans") for lan in c.remote_lans or []]
        except (ValueError, TypeError) as e:
            logger.error(f"OpenVPN {instance.id}: client {c.name!r} left out: {e}")
            continue
        ccds.append({"common_name": name, "address": str(address), "iroutes": iroutes})
        # the kernel route of a client's LAN: OpenVPN then picks the client by its iroute
        routes += iroutes

    return {
        "id": instance.id,
        "interface": instance.interface,
        "running": bool(instance.enabled),
        "revision": revision(instance),
        "server": {
            "port": port,
            "proto": _proto(instance.protocol),
            "subnet": str(subnet),
            "cipher": _token(instance.cipher, "cipher"),
            "auth": _token(instance.auth, "auth"),
            "tls_version_min": _token(instance.tls_version_min, "tls_version_min"),
            "dns": dns,
            "redirect_gateway": instance.tunnel_mode == "full",
            "push_routes": push,
            "routes": routes,
            "clients": ccds,
            "user_auth": _user_auth(instance),
            "pki": pki,
        },
    }


def _user_auth(instance) -> bool:
    """An unknown value asks for the password: never less than was meant."""
    return getattr(instance, "auth_mode", None) not in (None, "cert")


def _pem(value, field: str) -> Optional[str]:
    if not value:
        return None
    s = str(value).strip()
    if len(s) > _PEM_MAX or any(not (c in "\r\n" or 0x20 <= ord(c) < 0x7f) for c in s):
        raise ValueError(f"{field}: invalid block")
    return s


# Secret blocks of an imported profile, kept sealed in the stored .ovpn (2.26.0)
_SECRET_BLOCK = re.compile(r"<(key|tls-crypt|tls-crypt-v2|tls-auth)>\s*(.*?)\s*</\1>", re.DOTALL | re.IGNORECASE)


def _block_kind(tag: str) -> str:
    return "ovpn_key" if tag.lower() == "key" else "ovpn_tls"


async def seal_profile(text: str) -> str:
    """The .ovpn with its <key> and TLS key blocks sealed by madmind (each
    block checked as a PEM-like block first); blocks already sealed kept."""
    out, pos = [], 0
    for m in _SECRET_BLOCK.finditer(text or ""):
        tag, content = m.group(1), m.group(2).strip()
        if not vault.is_sealed(content):
            block = _pem(content, tag)
            if block:
                content = await vault.seal(_block_kind(tag), block)
        out.append(text[pos:m.start()])
        out.append(f"<{tag}>\n{content}\n</{tag}>")
        pos = m.end()
    out.append((text or "")[pos:])
    return "".join(out)


def profile_sealed(text: Optional[str]) -> bool:
    return all(vault.is_sealed(m.group(2).strip()) for m in _SECRET_BLOCK.finditer(text or ""))


async def seal_existing(session: AsyncSession) -> int:
    """Imported profiles and passwords stored before 2.26.0 (or restored from
    such an archive) sealed by madmind; commits when any row changed."""
    from .models import OvpnInstance

    changed = 0
    for inst in (await session.execute(select(OvpnInstance))).scalars().all():
        if inst.imported_config and not profile_sealed(inst.imported_config):
            try:
                inst.imported_config = await seal_profile(inst.imported_config)
                changed += 1
            except ValueError as e:
                logger.error(f"OpenVPN instance {inst.id!r}: profile not sealed: {e}")
        if vault.plain(inst.auth_password):
            if any(ord(c) < 32 or ord(c) == 127 for c in inst.auth_password):
                logger.error(f"OpenVPN instance {inst.id!r}: password not sealed (control character)")
                continue
            inst.auth_password = await vault.seal("ovpn_password", inst.auth_password)
            changed += 1
    if changed:
        await session.commit()
        logger.info(f"OpenVPN: {changed} secret(s) sealed by madmind")
    return changed


def client_spec(instance, key_id: str) -> dict:
    """The madmind instance of an imported client profile (ValueError when
    the stored .ovpn or a value is not acceptable). The .ovpn goes through
    the same whitelist parser as an import: only remote, proto and the
    inline blocks are taken from it. The key, TLS key and password are blobs
    sealed under madmind's key `key_id`."""
    check_instance_id(instance.id)
    check_interface(instance.interface)
    if not instance.imported_config:
        raise ValueError("no stored .ovpn")
    parsed = OpenVPNService.parse_imported_ovpn(instance.imported_config)
    remote = str(parsed.get("remote_host") or "")
    if not _HOST_RE.fullmatch(remote) or remote.startswith("-"):
        raise ValueError(f"remote {remote!r}")
    port = int(parsed.get("remote_port") or 1194)
    if not 1 <= port <= 65535:
        raise ValueError(f"remote port {port}")
    ca = _pem(parsed.get("ca"), "ca")
    if not ca:
        raise ValueError("stored .ovpn without CA")
    profile: dict = {"remote": remote, "port": port, "proto": _proto(parsed.get("proto")), "ca": ca}
    cert = _pem(parsed.get("cert"), "cert")
    key = vault.check(parsed["key"], "ovpn_key", key_id) if parsed.get("key") else None
    if bool(cert) != bool(key):
        raise ValueError("a client certificate needs its key")
    if cert:
        profile["cert"], profile["key"] = cert, key
    for kind, field in (("crypt_v2", "tls_crypt_v2"), ("crypt", "tls_crypt"), ("auth", "tls_auth")):
        block = parsed.get(field)
        if block:
            block = vault.check(block, "ovpn_tls", key_id)
            tls = {"kind": kind, "key": block}
            if kind == "auth":
                direction = str(parsed.get("tls_auth_direction") or "1")
                if direction not in ("0", "1"):
                    raise ValueError(f"key-direction {direction!r}")
                tls["direction"] = int(direction)
            profile["tls"] = tls
            break
    if instance.auth_username and instance.auth_password:
        v = instance.auth_username
        if len(v) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("invalid character in the credentials")
        profile["credentials"] = {"username": v,
                                  "password": vault.check(instance.auth_password, "ovpn_password", key_id)}
    return {
        "id": instance.id,
        "interface": instance.interface,
        "running": bool(instance.enabled),
        "client": profile,
    }


async def desired(session: AsyncSession, up: Optional[str] = None,
                  down: Optional[str] = None) -> tuple[list[dict], dict[str, str]]:
    """(instances, {instance id: why it was left out}). `up`/`down` take one
    instance as running/stopped whatever the database says (start, stop)."""
    from .models import OvpnClient, OvpnInstance

    rows = (await session.execute(select(OvpnInstance).order_by(OvpnInstance.created_at, OvpnInstance.id))).scalars().all()
    key_id = await vault.key_id() if rows else ""
    instances: list[dict] = []
    skipped: dict[str, str] = {}
    seen_ifaces, seen_ports = set(), set()
    for inst in rows:
        try:
            if inst.direction == "client":
                spec = client_spec(inst, key_id)
            else:
                clients = (await session.execute(
                    select(OvpnClient).where(OvpnClient.instance_id == inst.id)
                    .order_by(OvpnClient.created_at, OvpnClient.id))).scalars().all()
                spec = server_spec(inst, clients, key_id)
        except (ValueError, TypeError) as e:
            # never a key or a password in a log line: the messages above do not carry them
            logger.error(f"OpenVPN instance {inst.id!r} left out: {e}")
            skipped[inst.id] = str(e)
            continue
        if inst.id == up:
            spec["running"] = True
        if inst.id == down:
            spec["running"] = False
        server = spec.get("server")
        port = (server["port"], server["proto"]) if server else None
        if spec["interface"] in seen_ifaces or (port and port in seen_ports):
            skipped[inst.id] = f"interface {spec['interface']} or port used twice"
            continue
        seen_ifaces.add(spec["interface"])
        if port:
            seen_ports.add(port)
        instances.append(spec)
    return instances, skipped


async def apply(session: AsyncSession, up: Optional[str] = None, down: Optional[str] = None) -> dict:
    """Send the desired set to madmind. Returns madmind's reply with
    `skipped` added; OvpnSyncError when madmind does not take it."""
    async with _lock:
        try:
            instances, skipped = await desired(session, up=up, down=down)
            # before the call: a daemon that does not answer now may still
            # run these servers, from the set it keeps
            if any((i.get("server") or {}).get("user_auth") for i in instances):
                logins_wanted.set()
            else:
                logins_wanted.clear()
            # one systemctl per unit that changes, each bounded at 90 s by madmind
            reply = await get_client().call("ovpn_apply", {"instances": instances}, timeout=300.0)
        except (MadmindError, vault.VaultError) as e:
            raise OvpnSyncError(str(e)) from e
    for err in reply.get("errors", []):
        logger.error(f"OpenVPN {err.get('instance')}: {err.get('error')}")
    reply["skipped"] = skipped
    return reply


def failed(reply: dict, instance_id: str) -> Optional[str]:
    """Why an instance was not brought in line, or None."""
    sk = reply.get("skipped", {}).get(instance_id)
    if sk:
        return sk
    for err in reply.get("errors", []):
        if err.get("instance") in (instance_id, "*"):
            return err.get("error") or "errore"
    return None


# --- Status ----------------------------------------------------------------------

async def status() -> dict[str, dict]:
    """madmind's ovpn_status by instance id ({} when madmind does not answer)."""
    try:
        reply = await get_client().call("ovpn_status", timeout=30)
    except MadmindError as e:
        logger.warning(f"OpenVPN status: {e}")
        return {}
    return {i.get("id"): i for i in reply.get("instances", [])}


def is_running(live: dict, instance_id: str) -> bool:
    return bool((live.get(instance_id) or {}).get("active"))


def connected_clients(live: dict, instance_id: str) -> list[dict]:
    """The connected clients of a server, in the shape of the old status file
    reader (`connected_since_epoch` for parse_connected_since)."""
    return [{
        "common_name": c.get("common_name"),
        "real_address": c.get("real_address"),
        "virtual_address": c.get("virtual_address"),
        "bytes_received": int(c.get("bytes_received") or 0),
        "bytes_sent": int(c.get("bytes_sent") or 0),
        "connected_since_epoch": int(c.get("connected_since") or 0) or None,
    } for c in (live.get(instance_id) or {}).get("connected", [])]


def upstream_status(live: dict, instance_id: str) -> dict:
    """The upstream connection of a client instance."""
    i = live.get(instance_id) or {}
    state = (i.get("state") or "").upper()
    return {
        "state": state or "unknown",
        "connected": state == "CONNECTED",
        "tunnel_ip": i.get("tunnel_ip"),
        "bytes_in": int(i.get("bytes_in") or 0),
        "bytes_out": int(i.get("bytes_out") or 0),
        "systemd_active": bool(i.get("active")),
    }


async def kill(instance_id: str, common_name: str) -> bool:
    """Disconnect a client of a server now (False when it was not connected
    or madmind did not answer)."""
    try:
        r = await get_client().call("ovpn_kill", {"id": instance_id, "common_name": common_name}, timeout=20)
    except MadmindError as e:
        logger.warning(f"OpenVPN kill {instance_id}/{common_name}: {e}")
        return False
    return bool(r.get("killed"))


async def disconnect(clients: list[tuple[str, str]], connected_only: bool = False) -> None:
    """Close the sessions of these (instance, client). Unlike `kill`, raises
    when madmind did not answer: the caller must know they are closed.
    `connected_only`: only the ones the status shows, for a list checked often."""
    if not clients:
        return
    live = await get_client().call("ovpn_status", timeout=30)
    active = {i.get("id"): {c.get("common_name") for c in i.get("connected", [])}
              for i in live.get("instances", []) if i.get("active")}
    for instance_id, common_name in clients:
        if instance_id in active and (not connected_only or common_name in active[instance_id]):
            await get_client().call("ovpn_kill", {"id": instance_id, "common_name": common_name}, timeout=20)


# --- Migration -------------------------------------------------------------------

def _marker() -> Path:
    from config import get_settings
    return Path(get_settings().data_dir) / "openvpn" / "madmind"


def _unit_active(unit: str) -> bool:
    """A running unit has its control group."""
    template = unit.split("@")[0].replace("-", "\\x2d")
    return Path("/sys/fs/cgroup/system.slice", f"system-{template}.slice", f"{unit}.service").is_dir()


async def migrate_from_files(session: AsyncSession) -> None:
    """Once, on an instance upgraded from the files the backend wrote (before
    2.22.0). An instance whose unit runs is marked enabled: an import started
    its client without recording it, and madmind stops what is not enabled.
    Then what madmind does not write goes. The configurations themselves sit
    where madmind writes them and are replaced at its first apply (a running
    instance restarts once on the new file)."""
    from .models import OvpnInstance

    marker = _marker()
    if marker.exists():
        return
    for inst in (await session.execute(select(OvpnInstance))).scalars().all():
        try:
            unit = f"openvpn-{'client' if inst.direction == 'client' else 'server'}@{check_instance_id(inst.id)}"
        except ValueError:
            continue
        if not inst.enabled and _unit_active(unit):
            inst.enabled = True
            logger.info(f"OpenVPN {inst.id}: running, now enabled (madmind starts it at boot)")
    await session.commit()
    # what madmind does not write: a second copy of each client instance's
    # configuration, the old status files
    from core.madmind.modules import module_task
    if not await module_task("openvpn", "migrate"):
        return   # tried again at the next start
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("OpenVPN configurations are madmind's (ovpn_apply)\n")
    except OSError as e:
        logger.warning(f"OpenVPN: {marker}: {e}")


async def settle_nat_lan(session: AsyncSession) -> int:
    """nat_lan of the instances from before 2.32.0 (core.firewall.ir_vpn)."""
    from core.firewall import ir_vpn
    from modules.openvpn.models import OvpnInstance
    from modules.openvpn.service import OpenVPNService

    async def client_nat(_inst) -> bool:
        return False

    return await ir_vpn.settle_nat_lan(session, OvpnInstance, client_nat, OpenVPNService._get_default_interface())
