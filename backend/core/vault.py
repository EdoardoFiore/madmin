"""
Secrets sealed by madmind (MADMIN 2.26.0).

VPN secrets (WireGuard keys, IPsec pre-shared keys, the key blocks and
password of an imported OpenVPN profile) are stored only as blobs sealed
with a key that madmind alone holds:

    mms1.<key id, 16 hex>.<kind>.<base64url>

The backend generates keys (`generate`) and seals values from outside
(`seal`) through madmind, keeps the blobs in its tables and sends them back
as they are in `wg_apply` / `ipsec_apply` / `ovpn_apply`, where madmind opens
them. Nothing here can open a blob. A backup made with a passphrase carries
madmind's key (`export_key`); a restore elsewhere seals the blobs again
under the local key (`reseal`).
"""
import logging
import re
from typing import Iterable, Optional

from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

PREFIX = "mms1."
KINDS = ("wg_private", "wg_client", "wg_psk", "ipsec_psk", "ovpn_key", "ovpn_tls", "ovpn_password",
         "ovpn_ca_key", "ovpn_server_key", "ovpn_client_key", "ovpn_tls_server", "module_file")
_SEALED = re.compile(r"^mms1\.([0-9a-f]{16})\.([a-z_]+)\.([A-Za-z0-9_-]+)$")

_key_id: Optional[str] = None


class VaultError(Exception):
    """madmind did not seal (not running, no key, a value it refuses)."""

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code

    @property
    def refused(self) -> bool:
        """The value was refused (rather than madmind not answering)."""
        return self.code in ("invalid", "bad_request")


def split(value) -> Optional[tuple[str, str]]:
    """(key id, kind) of a sealed value, or None."""
    if not isinstance(value, str):
        return None
    m = _SEALED.match(value)
    if not m or m.group(2) not in KINDS:
        return None
    return m.group(1), m.group(2)


def is_sealed(value) -> bool:
    return split(value) is not None


def plain(value) -> bool:
    """A value still to seal: set, and not a blob."""
    return isinstance(value, str) and value != "" and not value.startswith(PREFIX)


async def _call(method: str, params: Optional[dict] = None) -> dict:
    try:
        return await get_client().call(method, params)
    except MadmindError as e:
        raise VaultError(e.message or str(e), e.code) from e


async def key_id(refresh: bool = False) -> str:
    """The id of madmind's key (cached: it does not change while madmind runs
    with the same key file)."""
    global _key_id
    if _key_id is None or refresh:
        _key_id = (await _call("secret_info"))["key_id"]
    return _key_id


def check(value, kind: str, local_id: str) -> str:
    """A sealed value of `kind` under the local key (ValueError otherwise),
    for the specs: madmind would refuse the whole set for one bad value."""
    parts = split(value)
    if parts is None:
        raise ValueError(f"{kind}: secret not sealed")
    if parts[1] != kind:
        raise ValueError(f"{kind}: secret sealed as {parts[1]}")
    if parts[0] != local_id:
        raise ValueError(f"{kind}: secret sealed with another key (restore without passphrase?)")
    return value


async def generate(kind: str) -> tuple[str, Optional[str]]:
    """A new WireGuard key or PSK: (sealed, public key or None)."""
    reply = await _call("secret_generate", {"kind": kind})
    return reply["sealed"], reply.get("public")


async def seal(kind: str, value: str) -> str:
    return (await seal_reply(kind, value))[0]


async def seal_reply(kind: str, value: str) -> tuple[str, Optional[str]]:
    """(sealed, public key of a WireGuard private key or None)."""
    reply = await _call("secret_seal", {"kind": kind, "value": value})
    return reply["sealed"], reply.get("public")


async def export_key() -> dict:
    """{key_id, key}: only into an encrypted archive."""
    return await _call("secret_export_key")


async def reseal(key: Optional[dict], values: Iterable[str]) -> list[Optional[str]]:
    """The values under the local key: kept when already, sealed again when
    they open with `key` (another instance's), None otherwise."""
    values = list(values)
    if not values:
        return []
    local = await key_id()
    if key is None:
        return [v if (split(v) or ("",))[0] == local else None for v in values]
    reply = await _call("secret_reseal", {"key_id": key.get("key_id", ""), "key": key.get("key", ""),
                                          "values": values})
    return reply["values"]


async def wg_client_config(**fields) -> str:
    """A WireGuard client's profile, composed by madmind with its sealed keys."""
    return (await _call("wg_client_config", {k: v for k, v in fields.items() if v is not None}))["config"]
