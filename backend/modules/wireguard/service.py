"""
WireGuard Module - Service Layer

Client profiles, IP allocation, QR codes, firewall names. Interfaces,
keys and peers go through madmind (sync.py).
"""
import re
import subprocess
import logging
from ipaddress import ip_network
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from .models import WgInstance, WgClient
from core.validation import check_client_name, check_endpoint
from core.network.utils import get_public_ip  # noqa: F401 (router imports it from here)
from core.firewall import naming

logger = logging.getLogger(__name__)


def _check_wg_values(*values) -> None:
    """Refuse values that would start a new line in a WireGuard config."""
    for v in values:
        if v is not None and any(ord(c) < 32 or ord(c) == 127 for c in str(v)):
            raise ValueError(f"Invalid character in WireGuard setting {v!r}")


# An interface name as madmind takes it (madmind-api wireguard.rs), without
# '+' (a firewall interface wildcard: "wg+" would match every WireGuard
# interface) and without '/'.
_WG_INTERFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
# A WireGuard key: 32 bytes in base64 (43 characters, the last one limited by
# the padding bits, then '=').
_WG_KEY_RE = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


def check_wg_interface(name: str) -> str:
    """The interface name, or ValueError."""
    if not isinstance(name, str) or not _WG_INTERFACE_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError(f"Invalid WireGuard interface name {name!r}")
    return name


def check_wg_key(key: str) -> str:
    """A base64 WireGuard key, or ValueError."""
    if not isinstance(key, str) or not _WG_KEY_RE.fullmatch(key):
        raise ValueError("Invalid WireGuard key")
    return key


def check_wg_allowed_ips(value: str) -> str:
    """A comma-separated list of IP networks, normalized, or ValueError."""
    parts = [p.strip() for p in str(value or "").split(",") if p.strip()]
    if not parts:
        raise ValueError("Empty AllowedIPs")
    return ", ".join(str(ip_network(p, strict=False)) for p in parts)


class WireGuardService:
    """WireGuard helpers: client profiles, IP allocation, firewall names.
    Interfaces, keys and peers are madmind's (sync.py, wg_apply)."""

    # =========================================================================
    # CLIENT MODE — import
    # =========================================================================

    @staticmethod
    def parse_imported_wg(text: str) -> dict:
        """Parse a WireGuard .conf file. Returns structured dict + warnings list."""
        result: dict = {
            "private_key": None,
            "address": None,
            "dns": None,
            "peer_public_key": None,
            "peer_psk": None,
            "peer_endpoint": None,
            "peer_allowed_ips": None,
            "persistent_keepalive": None,
            "warnings": [],
        }

        section = None
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line == "[Interface]":
                section = "interface"
                continue
            if line == "[Peer]":
                section = "peer"
                continue
            if "=" not in line:
                continue

            key, _, val = line.partition("=")
            key = key.strip().lower()
            val = val.strip()

            if section == "interface":
                if key == "privatekey":
                    result["private_key"] = val
                elif key == "address":
                    result["address"] = val.split(",")[0].strip()
                elif key == "dns":
                    result["dns"] = val
            elif section == "peer":
                if key == "publickey":
                    result["peer_public_key"] = val
                elif key == "presharedkey":
                    result["peer_psk"] = val
                elif key == "endpoint":
                    result["peer_endpoint"] = val
                elif key == "allowedips":
                    result["peer_allowed_ips"] = val
                elif key == "persistentkeepalive":
                    try:
                        result["persistent_keepalive"] = int(val)
                    except ValueError:
                        pass

        if not result["private_key"]:
            result["warnings"].append("PrivateKey not found in [Interface]")
        if not result["peer_public_key"]:
            result["warnings"].append("No [Peer] section or PublicKey missing")
        if not result["peer_endpoint"]:
            result["warnings"].append("Peer Endpoint not specified")

        return result

    @staticmethod
    async def allocate_client_ip(session: AsyncSession, instance: WgInstance) -> str:
        """Allocate next available IP for client."""
        network = ip_network(instance.subnet, strict=False)
        
        result = await session.execute(
            select(WgClient.allocated_ip).where(WgClient.instance_id == instance.id)
        )
        allocated = {row[0].split('/')[0] for row in result.fetchall()}
        allocated.add(str(list(network.hosts())[0]))  # Server IP
        
        for host in network.hosts():
            if str(host) not in allocated:
                return f"{host}/32"
        
        raise RuntimeError("Nessun IP disponibile nella subnet")
    
    @staticmethod
    async def generate_client_config(instance: WgInstance, client: WgClient, endpoint: str) -> str:
        """Generate client config file content.

        Uses per-client overrides if set, otherwise falls back to instance defaults.
        The client's keys are sealed: madmind composes the profile (2.26.0).
        """
        # Per-client AllowedIPs override or instance default
        if client.allowed_ips:
            # Per-client override takes priority
            allowed_ips = client.allowed_ips
        elif instance.tunnel_mode == "split" and instance.routes:
            # Split tunnel: use routes from instance (only configured routes)
            routes = [r.get('network', '') for r in instance.routes if r.get('network')]
            allowed_ips = ", ".join(routes)
        elif instance.default_allowed_ips and instance.default_allowed_ips != "0.0.0.0/0, ::/0":
            # User explicitly set custom default_allowed_ips
            allowed_ips = instance.default_allowed_ips
        else:
            # Full tunnel or no routes defined
            allowed_ips = "0.0.0.0/0, ::/0"

        # Site-to-site: append MADMIN-side LANs to AllowedIPs so clients route
        # LAN-bound traffic through the tunnel. Skip when full-tunnel (0.0.0.0/0
        # already covers them) and dedupe.
        if getattr(instance, "site_to_site", False) and getattr(instance, "site_to_site_lans", None):
            existing = {a.strip() for a in allowed_ips.split(",") if a.strip()}
            covers_all = "0.0.0.0/0" in existing
            if not covers_all:
                for lan in instance.site_to_site_lans:
                    lan = lan.strip()
                    if lan and lan not in existing:
                        existing.add(lan)
                allowed_ips = ", ".join(sorted(existing))
        
        # Per-client DNS override or instance default
        if client.dns:
            dns = client.dns
        else:
            dns = ", ".join(instance.dns_servers) if instance.dns_servers else "8.8.8.8, 1.1.1.1"

        # The profile is run by wg-quick on whoever imports it: a value with a
        # newline would add PostUp = <command>. The API validates these; rows
        # that did not come through it are refused here.
        check_client_name(client.name)
        check_endpoint(endpoint)
        _check_wg_values(dns, allowed_ips, client.allocated_ip)

        from core import vault
        return await vault.wg_client_config(
            private_key=client.private_key,
            preshared_key=client.preshared_key or None,
            address=client.allocated_ip,
            dns=dns,
            peer_public_key=instance.public_key,
            allowed_ips=allowed_ips,
            endpoint=f"{endpoint}:{instance.port}",
            keepalive=25,
        )
    
    @staticmethod
    def generate_qr_code(config: str) -> bytes:
        """Generate QR code PNG for config."""
        try:
            result = subprocess.run(
                ['qrencode', '-t', 'PNG', '-o', '-'],
                input=config.encode('utf-8'), capture_output=True, text=False, check=True, timeout=30
            )
            return result.stdout
        except FileNotFoundError:
            raise RuntimeError("qrencode non installato")
    
    # --- Firewall ---
    #
    # Built from the database by hooks/firewall_ir.py (MADMIN 2.11.0: no
    # firewall code runs here). The core jumps to the module chains:
    # input → mod_wg_input, forward → mod_wg_forward → per instance, group
    # and client chains, postrouting → mod_wg_nat. The names below are the
    # chains' names in that ruleset.

    # Module-level chains
    WG_INPUT_CHAIN = "MOD_WG_INPUT"
    WG_FORWARD_CHAIN = "MOD_WG_FORWARD"
    WG_NAT_CHAIN = "MOD_WG_NAT"
    
    @staticmethod
    def _get_group_chain_name(chain_id: str, group_name: str) -> str:
        """Group chain name — WG_GRP_{inst_6}_{group_6}_{hash_4}, 25 chars."""
        return naming.hashed_chain_name("WG_GRP_", chain_id, group_name)

    @staticmethod
    async def register_module_chains(db) -> bool:
        """
        Register the WireGuard module chains (module_chain rows): the core
        jumps to them, in priority order. Called after installation and on
        startup.
        """
        from core.firewall.orchestrator import firewall_orchestrator
        
        await firewall_orchestrator.register_module_chain(
            db,
            module_id="wireguard",
            chain_name=WireGuardService.WG_INPUT_CHAIN,
            parent_chain="INPUT",
            priority=50,
            table_name="filter"
        )
        
        await firewall_orchestrator.register_module_chain(
            db,
            module_id="wireguard",
            chain_name=WireGuardService.WG_FORWARD_CHAIN,
            parent_chain="FORWARD",
            priority=50,
            table_name="filter"
        )
        
        # NAT chain - register for POSTROUTING
        # Note: NAT chains are in nat table, need separate handling
        await firewall_orchestrator.register_module_chain(
            db,
            module_id="wireguard",
            chain_name=WireGuardService.WG_NAT_CHAIN,
            parent_chain="POSTROUTING",
            priority=50,
            table_name="nat"
        )
        
        logger.info("WireGuard module chains registered successfully")
        return True

    # --- Per-client chains (names) ---

    @staticmethod
    def _get_client_chain_name(instance_id: str, client_name: str) -> str:
        """Client filter chain name — WG_CLI_{inst_6}_{cli_6}_{hash_4}, 25 chars."""
        return naming.hashed_chain_name(
            "WG_CLI_", instance_id.replace('wg_', ''), client_name
        )
    
    @staticmethod
    def _get_client_nat_chain_name(instance_id: str, client_name: str) -> str:
        """NAT counterpart of _get_client_chain_name — 26 chars."""
        return naming.hashed_chain_name(
            "WG_CNAT_", instance_id.replace('wg_', ''), client_name
        )

    @staticmethod
    def get_effective_client_config(client, instance) -> dict:
        """Calculate effective AllowedIPs and DNS for a client.
        
        Priority:
        1. Client override (if set)
        2. Instance default (if set)
        3. Legacy fallback based on tunnel_mode
        
        Returns dict with effective_allowed_ips, effective_dns, has_overrides.
        """
        # Calculate effective AllowedIPs
        if client.allowed_ips:
            effective_allowed_ips = client.allowed_ips
            has_ips_override = True
        elif instance.default_allowed_ips:
            effective_allowed_ips = instance.default_allowed_ips
            has_ips_override = False
        elif instance.tunnel_mode == "full":
            effective_allowed_ips = "0.0.0.0/0, ::/0"
            has_ips_override = False
        else:
            # Split tunnel fallback
            routes = [r.get('network', '') for r in (instance.routes or []) if r.get('network')]
            routes.append(instance.subnet)
            effective_allowed_ips = ", ".join(routes)
            has_ips_override = False
        
        # Calculate effective DNS
        if client.dns:
            effective_dns = client.dns
            has_dns_override = True
        elif instance.dns_servers:
            effective_dns = ", ".join(instance.dns_servers)
            has_dns_override = False
        else:
            effective_dns = "8.8.8.8, 1.1.1.1"
            has_dns_override = False
        
        return {
            "effective_allowed_ips": effective_allowed_ips,
            "effective_dns": effective_dns,
            "has_overrides": has_ips_override or has_dns_override
        }

wireguard_service = WireGuardService()
