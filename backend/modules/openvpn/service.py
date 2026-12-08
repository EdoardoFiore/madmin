"""
OpenVPN Module - Service Layer

Business logic for OpenVPN operations: client profiles, the .ovpn import
parser and IP allocation. The configurations and the units are madmind's
(sync.py, since 2.22.0), so is the PKI (pki.py, since 2.27.0).
"""
import logging
import re
from pathlib import Path
from typing import Dict, Optional
from datetime import datetime, timezone
from ipaddress import IPv4Network
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from .models import OvpnInstance, OvpnClient
from core.validation import check_client_name, check_endpoint
from core.network.utils import get_default_interface
from core.firewall import naming
from core.timeutil import utcnow

logger = logging.getLogger(__name__)


# Instance ids become directory and file names under /etc/openvpn and
# /var/log/openvpn ("<name>" reduced to [a-z0-9], or "cli_<name>").
_OVPN_ID_RE = re.compile(r"[a-z0-9_-]{1,24}")
# Interface names: what the kernel accepts, without '+' (a firewall interface wildcard)
_OVPN_IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")


def check_instance_id(instance_id: str) -> str:
    """An instance id safe as a path component, or ValueError."""
    if not isinstance(instance_id, str) or not _OVPN_ID_RE.fullmatch(instance_id):
        raise ValueError(f"Invalid OpenVPN instance id {instance_id!r}")
    return instance_id


def check_interface(name: str) -> str:
    """A tun interface name, or ValueError."""
    if not isinstance(name, str) or not _OVPN_IFACE_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError(f"Invalid OpenVPN interface name {name!r}")
    return name


def _check_directive_values(instance) -> None:
    """
    Values of the instance written as OpenVPN directives. The API validates
    them; rows restored from an archive or older data did not go through it.
    OpenVPN runs as root while it reads the file: a newline in a value would
    add directives (script-security 2 + up = a root command).
    """
    check_instance_id(instance.id)
    check_interface(instance.interface)
    if getattr(instance, "port", None) is not None and not 1 <= int(instance.port) <= 65535:
        raise ValueError(f"Invalid OpenVPN port {instance.port!r}")
    if getattr(instance, "subnet", None):
        IPv4Network(instance.subnet, strict=False)
    values = [instance.name, instance.protocol, instance.cipher,
              getattr(instance, "auth", ""), getattr(instance, "tls_version_min", ""),
              *(instance.dns_servers or [])]
    for v in values:
        if v is not None and any(ord(c) < 32 or ord(c) == 127 or c == '"' for c in str(v)):
            raise ValueError(f"Invalid character in OpenVPN setting {v!r}")

# Paths
OPENVPN_BASE_DIR = Path("/etc/openvpn/server")
OPENVPN_CLIENT_DIR = Path("/etc/openvpn/client")


class OpenVPNService:
    """Service class for OpenVPN operations."""
    
    # Firewall chain names
    OVPN_INPUT_CHAIN = "MOD_OVPN_INPUT"
    OVPN_FORWARD_CHAIN = "MOD_OVPN_FORWARD"
    OVPN_NAT_CHAIN = "MOD_OVPN_NAT"
    
    # =========================================================================
    # PKI MANAGEMENT
    # =========================================================================
    
    @staticmethod
    def get_instance_dir(instance_id: str) -> Path:
        """Get the directory for an instance (the id is checked: it is a path)."""
        return OPENVPN_BASE_DIR / check_instance_id(instance_id)
    
    @staticmethod
    def get_ccd_dir(instance_id: str) -> Path:
        """Get the CCD directory for an instance."""
        return OpenVPNService.get_instance_dir(instance_id) / "ccd"
    
    @staticmethod
    def get_cert_days_remaining(expiry: datetime) -> int:
        """Calculate days remaining until expiry."""
        if not expiry:
            return -1
        delta = expiry - utcnow()
        return max(0, delta.days)
    
    # =========================================================================
    # CLIENT PROFILE (the server configuration and its CCD files are
    # written by madmind from sync.server_spec since 2.22.0)
    # =========================================================================

    @staticmethod
    async def generate_client_config(instance: OvpnInstance, client: OvpnClient, endpoint: str) -> str:
        """The client's unified .ovpn, composed by madmind (2.27.0) with the
        client's sealed key and a tls-crypt-v2 client key of the server's."""
        # The profile runs on whoever imports it: a directive smuggled in here
        # (script-security + up) executes on their machine; madmind checks again
        _check_directive_values(instance)
        check_client_name(client.name)
        check_endpoint(endpoint)
        from . import pki
        return await pki.client_profile(instance, client, endpoint)

    # =========================================================================
    # CLIENT MODE — the imported .ovpn (written and run by madmind from
    # sync.client_spec since 2.22.0)
    # =========================================================================

    @staticmethod
    def parse_imported_ovpn(text: str) -> dict:
        """Parse a .ovpn client config. Returns dict + warnings list.

        Supports inline certificate blocks (<ca>, <cert>, <key>,
        <tls-crypt>, <tls-crypt-v2>, <tls-auth>).
        """
        result: dict = {
            "remote_host": None,
            "remote_port": 1194,
            "proto": "udp",
            "dev": "tun",
            "auth_user_pass_required": False,
            "ca": None,
            "cert": None,
            "key": None,
            "tls_crypt": None,
            "tls_crypt_v2": None,
            "tls_auth": None,
            "tls_auth_direction": None,
            "warnings": [],
        }

        # Extract inline blocks
        inline_re = re.compile(
            r'<(ca|cert|key|tls-crypt|tls-crypt-v2|tls-auth)>\s*(.*?)\s*</\1>',
            re.DOTALL | re.IGNORECASE,
        )
        for m in inline_re.finditer(text):
            tag = m.group(1).lower().replace("-", "_")
            content = m.group(2).strip()
            result[tag] = content

        stripped = inline_re.sub("", text)

        for line in stripped.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            parts = line.split()
            d = parts[0].lower()

            if d == "remote" and len(parts) >= 2 and result["remote_host"] is None:
                result["remote_host"] = parts[1]
                if len(parts) >= 3:
                    try:
                        result["remote_port"] = int(parts[2])
                    except ValueError:
                        pass
            elif d == "proto" and len(parts) >= 2:
                proto = parts[1].lower()
                # normalise tcp4/tcp6 → tcp, udp4/udp6 → udp
                result["proto"] = proto.rstrip("46")
            elif d == "dev" and len(parts) >= 2:
                result["dev"] = parts[1]
            elif d == "auth-user-pass":
                result["auth_user_pass_required"] = True
            elif d == "key-direction" and len(parts) >= 2:
                result["tls_auth_direction"] = parts[1]
            elif d == "tls-auth" and len(parts) >= 3:
                result["tls_auth_direction"] = parts[2]

        # Warnings
        if not result["remote_host"]:
            result["warnings"].append("'remote' directive not found")
        if not result["ca"]:
            result["warnings"].append("CA certificate missing (inline <ca> block required)")
        if not result["cert"]:
            result["warnings"].append("Client certificate missing (inline <cert> block required)")
        if not result["key"]:
            result["warnings"].append("Client key missing (inline <key> block required)")
        if not (result["tls_crypt"] or result["tls_crypt_v2"] or result["tls_auth"]):
            result["warnings"].append("No TLS auth/crypt key found (connection less secure)")
        if result["auth_user_pass_required"]:
            result["warnings"].append("Server requires username/password authentication")

        return result

    @staticmethod
    def parse_connected_since(conn_info: Dict) -> Optional[datetime]:
        """Connect time of a connected client (sync.connected_clients), or None.

        Prefers the epoch field, which only status-version 2+ provides. The
        human-readable fallback differs across versions — v1 emits ctime
        ("Thu Aug  3 09:00:00 2026"), v2 an ISO-like form — and assuming a
        single format silently blanked the column for every v1 status file.
        """
        epoch = conn_info.get('connected_since_epoch')
        if epoch:
            return datetime.fromtimestamp(epoch, timezone.utc)

        raw = (conn_info.get('connected_since') or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
            try:
                # OpenVPN prints local time
                return datetime.strptime(raw, fmt).astimezone(timezone.utc)
            except ValueError:
                continue
        return None

    
    # =========================================================================
    # IP ALLOCATION
    # =========================================================================
    
    @staticmethod
    async def allocate_client_ip(session: AsyncSession, instance: OvpnInstance) -> str:
        """Allocate next available IP for client."""
        network = IPv4Network(instance.subnet, strict=False)
        
        # Get all allocated IPs
        result = await session.execute(
            select(OvpnClient.allocated_ip).where(
                OvpnClient.instance_id == instance.id
            )
        )
        used_ips = {row[0].split('/')[0] for row in result.all()}
        
        # Server uses .1
        used_ips.add(str(network.network_address + 1))
        
        # Find first available
        for i, ip in enumerate(network.hosts()):
            if i == 0:  # Skip .1 (server)
                continue
            if str(ip) not in used_ips:
                return f"{ip}/32"
        
        raise ValueError("No available IPs in subnet")
    
    # =========================================================================
    # FIREWALL: built from the database by hooks/firewall_ir.py (no firewall
    # code runs here since 2.11.0); the names of its chains
    # =========================================================================
    
    @staticmethod
    def _get_default_interface() -> str:
        """Detect the default network interface."""
        return get_default_interface() or "eth0"

    @staticmethod
    def _get_group_chain_name(chain_id: str, group_name: str) -> str:
        """Group chain name — OVPN_GRP_{inst_6}_{group_6}_{hash_4}, 27 chars.

        The hash is what keeps two groups sharing their first characters apart:
        plain truncation put them in the same chain, and applying one flushed
        the other's rules.
        """
        return naming.hashed_chain_name("OVPN_GRP_", chain_id, group_name)


# Module instance
openvpn_service = OpenVPNService()

