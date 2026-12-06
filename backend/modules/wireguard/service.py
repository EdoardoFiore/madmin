"""
WireGuard Module - Service Layer

Business logic for WireGuard operations: key generation, config management,
interface control, IP allocation, QR code generation.
"""
import asyncio
import re
import subprocess
import logging
import urllib.request
from typing import Tuple, List, Optional
from pathlib import Path
from ipaddress import ip_interface, ip_network
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from .models import WgInstance, WgClient
from core.validation import check_client_name, check_endpoint
from core.network.utils import get_public_ip
from core.firewall import naming
from core.fsutil import atomic_write

logger = logging.getLogger(__name__)


def _check_wg_values(*values) -> None:
    """Refuse values that would start a new line in a WireGuard config."""
    for v in values:
        if v is not None and any(ord(c) < 32 or ord(c) == 127 for c in str(v)):
            raise ValueError(f"Invalid character in WireGuard setting {v!r}")


# What wg-quick accepts as an interface name, without '+' (a firewall
# interface wildcard: "wg+" would match every WireGuard interface). The name is also the
# file name under /etc/wireguard, so no '/' may ever reach it.
_WG_INTERFACE_RE = re.compile(r"[A-Za-z0-9_=.-]{1,15}")
# A WireGuard key: 32 bytes in base64 (43 characters, the last one limited by
# the padding bits, then '=').
_WG_KEY_RE = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


def check_wg_interface(name: str) -> str:
    """The interface name, or ValueError when wg-quick or a path would misread it."""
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
WIREGUARD_CONFIG_DIR = Path("/etc/wireguard")


class WireGuardService:
    """Service class for WireGuard operations."""
    
    @staticmethod
    def _run_wg_command(args: List[str], input_data: str = None) -> str:
        """Execute a 'wg' command."""
        try:
            result = subprocess.run(
                ['wg'] + args,
                capture_output=True, text=True, check=True,
                input=input_data, timeout=30
            )
            return result.stdout.strip()
        except FileNotFoundError:
            raise RuntimeError("WireGuard non installato")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"Comando WireGuard fallito: {e.stderr}")
    
    @staticmethod
    def generate_keypair() -> Tuple[str, str]:
        """Generate WireGuard key pair."""
        private_key = WireGuardService._run_wg_command(['genkey'])
        public_key = WireGuardService._run_wg_command(['pubkey'], input_data=private_key)
        return private_key, public_key
    
    @staticmethod
    def generate_psk() -> str:
        """Generate preshared key."""
        return WireGuardService._run_wg_command(['genpsk'])
    
    @staticmethod
    def create_server_config(interface: str, port: int, private_key: str, address: str) -> str:
        """Generate server interface config. Every value is checked here, also
        for rows that come from a restored archive: wg-quick runs the file as
        root, so a newline in a value would add directives (PostUp)."""
        check_wg_interface(interface)
        check_wg_key(private_key)
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid WireGuard port {port}")
        address = str(ip_interface(address))
        return f"""[Interface]
Address = {address}
ListenPort = {port}
PrivateKey = {private_key}
SaveConfig = false
"""
    
    @staticmethod
    def add_peer_to_config(config_path: Path, public_key: str, psk: str, 
                           allowed_ips: str, comment: str = "") -> None:
        """Append peer to config file."""
        # wg-quick runs this file as root: a newline in a value adds
        # directives, PostUp included
        peer_block = WireGuardService.peer_block(public_key, psk, allowed_ips, comment)
        # Read + atomic rewrite instead of an append: a crash mid-write
        # never leaves a truncated file that wg-quick refuses
        current = config_path.read_text() if config_path.exists() else ""
        atomic_write(config_path, current + peer_block, mode=0o600)

    @staticmethod
    def peer_block(public_key: str, psk: Optional[str], allowed_ips: str, comment: str = "") -> str:
        """One [Peer] section, every value checked."""
        _check_wg_values(comment)
        check_wg_key(public_key)
        if psk:
            check_wg_key(psk)
        allowed_ips = check_wg_allowed_ips(allowed_ips)
        block = f"\n[Peer]\n# {comment}\nPublicKey = {public_key}\n"
        if psk:
            block += f"PresharedKey = {psk}\n"
        return block + f"AllowedIPs = {allowed_ips}\n"
    
    @staticmethod
    def remove_peer_from_config(config_path: Path, public_key: str) -> None:
        """Remove peer from config by public key."""
        with open(config_path, "r") as f:
            lines = f.readlines()
        
        new_lines = []
        current_block = []
        block_contains_target = False
        
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("[Peer]") or stripped.startswith("[Interface]"):
                if current_block and not block_contains_target:
                    new_lines.extend(current_block)
                current_block = [line]
                block_contains_target = False
            else:
                current_block.append(line)
                if f"PublicKey = {public_key}" in stripped:
                    block_contains_target = True
        
        if current_block and not block_contains_target:
            new_lines.extend(current_block)
        
        atomic_write(config_path, "".join(new_lines))
    
    @staticmethod
    def start_interface(interface: str) -> bool:
        """Start WireGuard interface."""
        try:
            subprocess.run(['wg-quick', 'up', interface], check=True, capture_output=True, text=True, timeout=60)
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"wg-quick up {interface} failed: {(e.stderr or '').strip()[-500:]}")
            return False
        except subprocess.TimeoutExpired:
            logger.error(f"wg-quick up {interface} timed out")
            return False
    
    @staticmethod
    def stop_interface(interface: str) -> bool:
        """Stop WireGuard interface."""
        try:
            subprocess.run(['wg-quick', 'down', interface], check=True, capture_output=True, text=True, timeout=60)
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"wg-quick down {interface} failed: {(e.stderr or '').strip()[-500:]}")
            return False
        except subprocess.TimeoutExpired:
            logger.error(f"wg-quick down {interface} timed out")
            return False
    
    @classmethod
    async def bring_instance_up(cls, instance, db) -> bool:
        """
        Start an instance's interface. Shared by the /start endpoint and the
        on_startup restore hook. Its firewall is built from the database
        (hooks/firewall_ir.py) once the caller commits the new status.
        """
        return await asyncio.to_thread(cls.start_interface, instance.interface)

    @classmethod
    async def bring_instance_down(cls, instance, db) -> bool:
        """Stop an instance's interface (its firewall goes with the status)."""
        return await asyncio.to_thread(cls.stop_interface, instance.interface)

    @staticmethod
    def hot_reload_interface(interface: str) -> bool:
        """Apply config changes without restart."""
        config_path = WIREGUARD_CONFIG_DIR / f"{interface}.conf"
        try:
            stripped = subprocess.run(
                ['wg-quick', 'strip', str(config_path)],
                check=True, capture_output=True, text=True, timeout=60
            )
            subprocess.run(
                ['wg', 'syncconf', interface, '/dev/stdin'],
                input=stripped.stdout, check=True, capture_output=True, text=True, timeout=30
            )
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False
    
    @staticmethod
    def get_interface_status(interface: str) -> bool:
        """Check if interface is running."""
        try:
            subprocess.run(['wg', 'show', interface], check=True, capture_output=True, timeout=30)
            return True
        except (OSError, subprocess.SubprocessError):
            return False
    
    @staticmethod
    def get_peer_status(interface: str) -> dict:
        """
        Get status of all peers on an interface.
        
        Parses 'wg show {interface} dump' output.
        
        Returns:
            dict mapping public_key -> {
                'endpoint': str or None,
                'allowed_ips': str,
                'latest_handshake': int (unix timestamp or 0),
                'last_seen': str (ISO format or None),
                'is_connected': bool (handshake < 180 seconds),
                'rx_bytes': int,
                'tx_bytes': int
            }
        """
        import time
        from datetime import datetime, timezone
        
        peers = {}
        
        try:
            result = subprocess.run(
                ['wg', 'show', interface, 'dump'],
                capture_output=True, text=True, check=True, timeout=30
            )
            
            lines = result.stdout.strip().split('\n')
            # First line is interface info, skip it
            # Subsequent lines are peers
            # Format: public_key, preshared_key, endpoint, allowed_ips, latest_handshake, rx_bytes, tx_bytes, persistent_keepalive
            
            for line in lines[1:]:  # Skip interface line
                parts = line.split('\t')
                if len(parts) >= 7:
                    public_key = parts[0]
                    endpoint = parts[2] if parts[2] != '(none)' else None
                    allowed_ips = parts[3]
                    latest_handshake = int(parts[4]) if parts[4] else 0
                    rx_bytes = int(parts[5]) if parts[5] else 0
                    tx_bytes = int(parts[6]) if parts[6] else 0
                    
                    # Calculate connection status
                    now = int(time.time())
                    handshake_age = now - latest_handshake if latest_handshake > 0 else float('inf')
                    is_connected = handshake_age < 180  # Connected if handshake < 3 minutes
                    
                    # Format last seen as ISO timestamp
                    last_seen = None
                    if latest_handshake > 0:
                        last_seen = datetime.fromtimestamp(latest_handshake, tz=timezone.utc).isoformat()
                    
                    peers[public_key] = {
                        'endpoint': endpoint,
                        'allowed_ips': allowed_ips,
                        'latest_handshake': latest_handshake,
                        'last_seen': last_seen,
                        'is_connected': is_connected,
                        'rx_bytes': rx_bytes,
                        'tx_bytes': tx_bytes
                    }
            
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            # Interface might not be running
            pass
        except Exception as e:
            logger.warning(f"Could not get peer status for {interface}: {e}")
        
        return peers
    
    # =========================================================================
    # CLIENT MODE — import, materialize, upstream status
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
    def materialize_wg_client_instance(instance, parsed: dict) -> bool:
        """Write WireGuard client config to /etc/wireguard/{interface}.conf."""
        config_path = WIREGUARD_CONFIG_DIR / f"{instance.interface}.conf"

        lines = [
            "[Interface]",
            f"PrivateKey = {parsed['private_key']}",
        ]
        if parsed.get("address"):
            lines.append(f"Address = {parsed['address']}")
        if parsed.get("dns"):
            lines.append(f"DNS = {parsed['dns']}")

        lines += ["", "[Peer]", f"PublicKey = {parsed['peer_public_key']}"]
        if parsed.get("peer_psk"):
            lines.append(f"PresharedKey = {parsed['peer_psk']}")
        if parsed.get("peer_allowed_ips"):
            lines.append(f"AllowedIPs = {parsed['peer_allowed_ips']}")
        if parsed.get("peer_endpoint"):
            lines.append(f"Endpoint = {parsed['peer_endpoint']}")
        keepalive = parsed.get("persistent_keepalive") or instance.persistent_keepalive or 25
        lines.append(f"PersistentKeepalive = {keepalive}")

        atomic_write(config_path, "\n".join(lines) + "\n", mode=0o600)
        logger.info(f"Materialized WG client instance {instance.id} at {config_path}")
        return True

    @staticmethod
    def get_wg_client_upstream_status(interface: str) -> dict:
        """Get WireGuard client upstream connection status via wg show dump."""
        import time

        try:
            result = subprocess.run(
                ["wg", "show", interface, "dump"],
                capture_output=True, text=True, check=True, timeout=30
            )
            lines = result.stdout.strip().splitlines()
            for line in lines[1:]:  # skip interface line
                parts = line.split("\t")
                if len(parts) >= 7:
                    ts = int(parts[4]) if parts[4].isdigit() else 0
                    now = int(time.time())
                    connected = ts > 0 and (now - ts) < 180
                    return {
                        "state": "connected" if connected else "disconnected",
                        "connected": connected,
                        "endpoint": parts[2] if parts[2] != "(none)" else None,
                        "last_handshake": ts,
                        "rx_bytes": int(parts[5]) if parts[5].isdigit() else 0,
                        "tx_bytes": int(parts[6]) if parts[6].isdigit() else 0,
                    }
        except Exception:
            pass
        return {"state": "unknown", "connected": False, "endpoint": None,
                "last_handshake": 0, "rx_bytes": 0, "tx_bytes": 0}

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
    def generate_client_config(instance: WgInstance, client: WgClient, endpoint: str) -> str:
        """Generate client config file content.
        
        Uses per-client overrides if set, otherwise falls back to instance defaults.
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
        
        return f"""[Interface]
PrivateKey = {client.private_key}
Address = {client.allocated_ip}
DNS = {dns}

[Peer]
PublicKey = {instance.public_key}
PresharedKey = {client.preshared_key}
AllowedIPs = {allowed_ips}
Endpoint = {endpoint}:{instance.port}
PersistentKeepalive = 25
"""
    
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
