"""
strongSwan through madmind (MADMIN 2.21.0): the desired connections, built
from the database, go to madmind as one `ipsec_apply`; madmind loads them and
their pre-shared keys into charon over VICI and unloads (terminating their
SAs) every connection of its own that is no longer wanted. No swanctl file,
no swanctl command. Initiate, terminate and status go through madmind too.

Desired = every tunnel with enabled=True and at least one enabled Child SA.
Every value is checked again here (a row may come from a restored archive):
a tunnel that fails is left out and reported. madmind keeps the last set and
loads it again whenever charon (re)starts, so the tunnels are back after a
reboot or a restart of strongswan without the backend.

Certificates (auth pubkey) stay under /etc/swanctl/x509*: strongswan.service
loads them when charon starts.
"""
import asyncio
import ipaddress
import logging
import re
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core import vault
from core.madmind.client import MadmindError, get_client

from .service import conn_name

logger = logging.getLogger(__name__)

# One apply at a time: each one sends the whole set
_lock = asyncio.Lock()

_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
# Dash-joined keywords; ke1_..ke7_ = additional key exchanges (RFC 9370)
_PROPOSAL_RE = re.compile(r"[a-z0-9]+(?:_[a-z0-9]+)?(-[a-z0-9]+(?:_[a-z0-9]+)?)*")
_IDENTITY_RE = re.compile(r"[A-Za-z0-9@._:=,+/*%\- ]{1,255}")
_HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?")
_ACTIONS = {"none", "trap", "start", "clear", "restart", "hold"}
_MAX_SECONDS = 31_536_000
# Initiate: how long madmind waits for charon's outcome
INITIATE_TIMEOUT_MS = 5000


class IpsecSyncError(Exception):
    """madmind did not take the set (not running, refused)."""


# --- Spec -----------------------------------------------------------------------

def split_list(value) -> list[str]:
    """A comma/space separated field as a list."""
    return [p for p in str(value or "").replace(",", " ").split() if p]


def _address(item: str, field: str) -> str:
    if item == "%any":
        return item
    try:
        return str(ipaddress.ip_network(item, strict=False)) if "/" in item else str(ipaddress.ip_address(item))
    except ValueError:
        if _HOST_RE.fullmatch(item):
            return item
    raise ValueError(f"{field}: {item!r} is not an address or a host name")


def _addresses(value, field: str, default: Optional[str] = None) -> list[str]:
    items = split_list(value)
    if not items and default:
        items = [default]
    if not items or len(items) > 16:
        raise ValueError(f"{field}: 1 to 16 addresses")
    return [_address(i, field) for i in items]


def _proposals(value, field: str) -> list[str]:
    items = [p.strip() for p in str(value or "").split(",") if p.strip()]
    if not items or len(items) > 16 or not all(_PROPOSAL_RE.fullmatch(p) for p in items):
        raise ValueError(f"{field}: invalid proposal")
    return items


def _selectors(value, field: str) -> list[str]:
    items = split_list(value) or ["0.0.0.0/0"]
    if len(items) > 64:
        raise ValueError(f"{field}: more than 64 traffic selectors")
    out = []
    for item in items:
        # charon also reads net[proto/port]: the part after '[' stays as typed
        net, _, rest = item.partition("[")
        try:
            net = str(ipaddress.ip_network(net, strict=False))
        except ValueError:
            if net not in ("dynamic", "%dynamic"):
                raise ValueError(f"{field}: {item!r} is not a subnet") from None
        if rest and not re.fullmatch(r"[a-z0-9]*(/[a-z0-9%-]*)?\]", rest):
            raise ValueError(f"{field}: {item!r}")
        out.append(net + (f"[{rest}" if rest else ""))
    return out


def _identity(value, field: str) -> Optional[str]:
    s = str(value or "").strip()
    if not s:
        return None
    if not _IDENTITY_RE.fullmatch(s):
        raise ValueError(f"{field}: invalid identity")
    return s


def _seconds(value, field: str, default: int) -> int:
    n = default if value is None else int(value)
    if not 0 <= n <= _MAX_SECONDS:
        raise ValueError(f"{field}: invalid seconds")
    return n


def _action(value, field: str, default: str) -> str:
    a = str(value or default).lower()
    if a not in _ACTIONS:
        raise ValueError(f"{field}: {a!r}")
    return a


def resolve_remote_id(remote_id, remote_address) -> str:
    """The peer identity: the explicit Remote ID, else the remote address.
    The same value is the connection's remote id and the owner of its PSK,
    so each key belongs to one identity (no wildcard shared across tunnels)."""
    rid = str(remote_id or "").strip()
    return rid or str(remote_address or "").strip()


def child_spec(child, dpd_action: str) -> dict:
    if not _NAME_RE.fullmatch(str(child.name or "")):
        raise ValueError(f"Child SA name {child.name!r}")
    return {
        "name": child.name,
        "local_ts": _selectors(child.local_ts, "local_ts"),
        "remote_ts": _selectors(child.remote_ts, "remote_ts"),
        "esp_proposals": _proposals(child.esp_proposal or "aes256-sha256-modp2048", "esp_proposal"),
        # rekey_time, not life_time: charon derives life_time (+10%) itself
        "rekey_time": _seconds(child.esp_lifetime, "esp_lifetime", 3600),
        "start_action": _action(child.start_action, "start_action", "trap"),
        "close_action": _action(child.close_action, "close_action", "restart"),
        "dpd_action": dpd_action,
    }


def conn_spec(tunnel, children, key_id: str) -> dict:
    """The madmind connection of a tunnel and its enabled Child SAs
    (ValueError when a value is not acceptable). The PSK is a blob sealed
    under madmind's key `key_id` (2.26.0)."""
    version = str(tunnel.ike_version or "2")
    if version not in ("0", "1", "2"):
        raise ValueError(f"ike_version {version!r}")
    auth = str(tunnel.auth_method or "psk")
    if auth not in ("psk", "pubkey"):
        raise ValueError(f"auth_method {auth!r}")
    dpd_action = _action(tunnel.dpd_action, "dpd_action", "restart")
    kids = [child_spec(c, dpd_action) for c in children if c.enabled]
    if not kids:
        raise ValueError("no enabled Child SA")
    if len({k["name"] for k in kids}) != len(kids):
        raise ValueError("two Child SAs with the same name")

    remote_id = _identity(resolve_remote_id(tunnel.remote_id, tunnel.remote_address), "remote_id")
    spec = {
        "name": conn_name(tunnel.id),
        "version": int(version),
        "local_addrs": _addresses(tunnel.local_address, "local_address", default="%any"),
        "remote_addrs": _addresses(tunnel.remote_address, "remote_address"),
        "proposals": _proposals(tunnel.ike_proposal, "ike_proposal"),
        "rekey_time": _seconds(tunnel.ike_lifetime, "ike_lifetime", 28800),
        "dpd_delay": _seconds(tunnel.dpd_delay, "dpd_delay", 30),
        "encap": bool(tunnel.nat_traversal),
        # Aggressive Mode exists only in IKEv1
        "aggressive": version == "1" and str(tunnel.mode or "").lower() == "aggressive",
        "local": {"auth": auth},
        "remote": {"auth": auth},
        "children": kids,
    }
    local_id = _identity(tunnel.local_id, "local_id")
    if local_id:
        spec["local"]["id"] = local_id
    if remote_id:
        spec["remote"]["id"] = remote_id
    if auth == "psk":
        psk = tunnel.psk or ""
        if not psk:
            raise ValueError("pre-shared key missing")
        spec["psk"] = {"secret": vault.check(psk, "ipsec_psk", key_id), "owners": [remote_id] if remote_id else []}
    return spec


async def seal_psk(value):
    """A PSK typed in a form, sealed by madmind ("" and blobs as they are)."""
    return await vault.seal("ipsec_psk", value) if vault.plain(value) else value


async def seal_existing(session: AsyncSession) -> int:
    """PSKs stored before 2.26.0 (or restored from such an archive) sealed
    by madmind; commits when any row changed."""
    from .models import IpsecTunnel

    changed = 0
    for t in (await session.execute(select(IpsecTunnel))).scalars().all():
        if vault.plain(t.psk):
            if any(ord(c) < 32 or ord(c) == 127 for c in t.psk):
                logger.error(f"IPsec tunnel {t.name!r}: PSK not sealed (control character)")
                continue
            t.psk = await vault.seal("ipsec_psk", t.psk)
            changed += 1
    if changed:
        await session.commit()
        logger.info(f"IPsec: {changed} PSK(s) sealed by madmind")
    return changed


async def desired(session: AsyncSession, up=None, down=None) -> tuple[list[dict], dict[str, str]]:
    """(connections, {tunnel id: why it was left out}). `up`/`down` take one
    tunnel as enabled/disabled whatever the database says (start, stop)."""
    from .models import IpsecChildSa, IpsecTunnel

    tunnels = (await session.execute(select(IpsecTunnel).order_by(IpsecTunnel.name))).scalars().all()
    children = (await session.execute(select(IpsecChildSa).order_by(IpsecChildSa.name))).scalars().all()
    by_tunnel: dict = {}
    for c in children:
        by_tunnel.setdefault(c.tunnel_id, []).append(c)
    key_id = await vault.key_id() if any(t.psk for t in tunnels) else ""
    conns: list[dict] = []
    skipped: dict[str, str] = {}
    for t in tunnels:
        wanted = t.enabled
        if up is not None and str(t.id) == str(up):
            wanted = True
        if down is not None and str(t.id) == str(down):
            wanted = False
        if not wanted:
            continue
        try:
            conns.append(conn_spec(t, by_tunnel.get(t.id, []), key_id))
        except (ValueError, TypeError) as e:
            # never the key in a log line: the messages above do not carry it
            logger.error(f"IPsec tunnel {t.name!r} left out: {e}")
            skipped[str(t.id)] = str(e)
    return conns, skipped


async def apply(session: AsyncSession, up=None, down=None) -> dict:
    """Send the desired set to madmind. Returns madmind's reply with
    `skipped` added; IpsecSyncError when madmind does not take it."""
    async with _lock:
        try:
            conns, skipped = await desired(session, up=up, down=down)
            reply = await get_client().call("ipsec_apply", {"connections": conns}, timeout=120.0)
        except (MadmindError, vault.VaultError) as e:
            raise IpsecSyncError(str(e)) from e
    for err in reply.get("errors", []):
        logger.error(f"IPsec {err.get('connection')}: {err.get('error')}")
    if reply.get("deferred"):
        logger.warning("IPsec: charon not reachable, madmind loads the connections when it answers")
    reply["skipped"] = skipped
    return reply


def failed(reply: dict, tunnel_id) -> Optional[str]:
    """Why a tunnel's connection is not loaded, or None."""
    sk = reply.get("skipped", {}).get(str(tunnel_id))
    if sk:
        return sk
    name = conn_name(tunnel_id)
    for err in reply.get("errors", []):
        if err.get("connection") in (name, "*"):
            return err.get("error") or "errore"
    if reply.get("deferred"):
        return "charon (strongswan) non raggiungibile"
    return None


# --- Control ---------------------------------------------------------------------

_REASONS = [
    ("AUTHENTICATION_FAILED", "Authentication failed — check PSK and that Local/Remote ID match the peer (behind NAT a Local ID is required)"),
    ("INVALID_ID_INFORMATION", "Peer rejected the ID — Local/Remote ID do not match the peer config"),
    # NO_PROPOSAL_CHOSEN is also what a peer without that connection loaded
    # (tunnel stopped on its side) answers
    ("NO_PROPOSAL_CHOSEN", "No matching proposal — IKE/ESP algorithms differ from the peer, "
                           "or the tunnel is not enabled on the peer"),
    ("proposals inacceptable", "No matching proposal — IKE/ESP algorithms differ from the peer, "
                               "or the tunnel is not enabled on the peer"),
    ("TS_UNACCEPTABLE", "Traffic selectors rejected — local/remote subnets do not match the peer"),
    # Before "retransmit": a peer that answers INVALID_SYNTAX to a valid
    # IKE_SA_INIT is almost always an IKEv1-only gateway
    ("invalid_syntax", "Peer rejected IKE_SA_INIT as malformed (INVALID_SYNTAX) — the peer most likely does not support IKEv2 at all; try setting IKE version to 1"),
    ("retransmit", "No response from peer — unreachable / wrong remote address / UDP 500/4500 blocked"),
    # charon gave up before any retransmit was logged (no route, send failed)
    ("establishing IKE_SA", "No response from peer — IKE negotiation failed, endpoint unreachable"),
]


def initiate_reason(text: str) -> str:
    """charon's negotiation log as a short, actionable cause."""
    low = (text or "").lower()
    for marker, msg in _REASONS:
        if marker.lower() in low:
            return msg
    for ln in reversed((text or "").splitlines()):
        if ln.strip():
            return ln.strip()
    return "unknown error (see charon log: journalctl -u strongswan)"


def _timed_out(error: str) -> bool:
    # charon (vici initiate): "CHILD_SA 'x' not established after 5000ms"
    low = (error or "").lower()
    return "not established after" in low or "timed out" in low or "timeout" in low


async def initiate(tunnel_id, child: Optional[str] = None) -> tuple[bool, str]:
    """(started, reason). A negotiation still running when madmind stops
    waiting counts as started: charon goes on in the background."""
    params = {"ike": conn_name(tunnel_id), "timeout_ms": INITIATE_TIMEOUT_MS}
    if child:
        params["child"] = child
    try:
        r = await get_client().call("ipsec_initiate", params, timeout=INITIATE_TIMEOUT_MS / 1000 + 15)
    except MadmindError as e:
        return False, f"madmind: {e}"
    if r.get("success"):
        return True, ""
    err = r.get("error") or ""
    if _timed_out(err):
        logger.warning(f"IPsec {params['ike']}: still negotiating ({err})")
        return True, ""
    reason = initiate_reason("\n".join(r.get("log", []) + [err]))
    logger.error(f"IPsec {params['ike']}{'/' + child if child else ''} not initiated: {reason}")
    return False, reason


async def terminate(tunnel_id, child: Optional[str] = None) -> bool:
    """Terminate the IKE SA (or one Child SA). Nothing up is not an error."""
    params = {"ike": conn_name(tunnel_id), "timeout_ms": 3000}
    if child:
        params["child"] = child
    try:
        r = await get_client().call("ipsec_terminate", params, timeout=20)
    except MadmindError as e:
        logger.warning(f"IPsec terminate {params['ike']}: {e}")
        return False
    if not r.get("success"):
        logger.info(f"IPsec terminate {params['ike']}: {r.get('error')}")
    return True


# --- Status ----------------------------------------------------------------------

async def status() -> dict:
    """madmind's ipsec_status ({'charon': False, ...} when it does not answer)."""
    try:
        return await get_client().call("ipsec_status", timeout=20)
    except MadmindError as e:
        logger.warning(f"IPsec status: {e}")
        return {"charon": False, "loaded": [], "sas": []}


def disconnected() -> dict:
    """Status of a tunnel with no IKE SA (the normal down state)."""
    return {"ike_state": "DISCONNECTED", "local_host": None, "remote_host": None, "initiator": False,
            "established_time": None, "rekey_time": None, "child_sas": []}


def tunnel_status(reply: dict, tunnel_id) -> dict:
    """The status of one tunnel in the shape the views use: of its IKE SAs,
    the established one, with Child SAs, newest first."""
    name = conn_name(tunnel_id)
    matches = [sa for sa in reply.get("sas", []) if sa.get("name") == name]
    if not matches:
        return disconnected()

    def score(sa):
        state = sa.get("state")
        return (2 if state == "ESTABLISHED" else 1 if state == "CONNECTING" else 0,
                1 if sa.get("children") else 0, -int(sa.get("established") or 0))

    sa = max(matches, key=score)
    return {
        "ike_state": sa.get("state") or "",
        "local_host": sa.get("local_host"),
        "remote_host": sa.get("remote_host"),
        "initiator": bool(sa.get("initiator")),
        "established_time": int(sa.get("established") or 0),
        "rekey_time": int(sa.get("rekey_time") or 0),
        "child_sas": [{
            "name": c.get("name"),
            "state": c.get("state") or "",
            "bytes_in": int(c.get("bytes_in") or 0),
            "bytes_out": int(c.get("bytes_out") or 0),
            "packets_in": int(c.get("packets_in") or 0),
            "packets_out": int(c.get("packets_out") or 0),
        } for c in sa.get("children", [])],
    }


def installed_children(reply: dict) -> set[tuple[str, str]]:
    """(connection, Child SA name) of every installed Child SA."""
    return {(sa.get("name"), c.get("name")) for sa in reply.get("sas", [])
            for c in sa.get("children", []) if c.get("state") == "INSTALLED"}


# --- Migration -------------------------------------------------------------------

def _marker():
    from pathlib import Path
    from config import get_settings
    return Path(get_settings().data_dir) / "strongswan" / "madmind"


async def migrate_from_swanctl() -> None:
    """Once, on an instance upgraded from swanctl files (before 2.21.0):
    madmind removes the madmin_*.conf fragments and madmin_secrets.conf, so
    swanctl (run by strongswan.service when charon starts) does not load stale
    connections or keys next to madmind's. Those it already loaded carry the
    same names and ids: madmind replaces or unloads them at its first load."""
    from core.madmind.modules import module_task

    marker = _marker()
    if marker.exists():
        return
    if not await module_task("strongswan", "migrate"):
        return   # tried again at the next start
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("IPsec connections are madmind's (ipsec_apply)\n")
    except OSError as e:
        logger.warning(f"IPsec: {marker}: {e}")
