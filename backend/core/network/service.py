"""
MADMIN Network Service

Provides network interface information using psutil and netplan management.
"""
import logging
from typing import List, Dict, Optional, Tuple

from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

# Try to import psutil
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    logger.warning("psutil not installed. Network stats will be unavailable.")

# Try to import yaml
try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False
    logger.warning("PyYAML not installed. Netplan management will be unavailable.")

VIRTUAL_IFACE_PREFIXES = ('lo', 'wg', 'veth', 'docker', 'br-', 'virbr', 'tun', 'tap')


class NetworkService:
    """Service class for network interface information."""
    
    @staticmethod
    def get_interfaces(include_virtual: bool = False) -> List[Dict]:
        """
        Get all network interfaces with their details. Virtual and tunnel
        interfaces (wg, tun, tap, veth, bridges) only with include_virtual;
        never lo.

        Returns:
            List of dicts with interface info: name, addresses, mac, status, stats
        """
        if not PSUTIL_AVAILABLE:
            return []
        
        interfaces = []
        
        try:
            # Get interface addresses
            if_addrs = psutil.net_if_addrs()
            
            # Get interface stats
            if_stats = psutil.net_if_stats()
            
            # Get IO counters
            io_counters = psutil.net_io_counters(pernic=True)
            
            # /32s MADMIN adds for the firewall's IP pools: not interface
            # addresses the admin configured (listed apart, never in netplan)
            from core.firewall.natpool import managed_ips
            pool_ips = managed_ips()
            
            for iface_name, addrs in if_addrs.items():
                # Skip virtual/tunnel interfaces (callers that list them opt in)
                if iface_name == 'lo' or (not include_virtual and iface_name.startswith(VIRTUAL_IFACE_PREFIXES)):
                    continue

                iface_info = {
                    "name": iface_name,
                    "ipv4": None,
                    "ipv6": None,
                    "mac": None,
                    "is_up": False,
                    "speed": 0,
                    "mtu": 0,
                    "bytes_sent": 0,
                    "bytes_recv": 0,
                    "packets_sent": 0,
                    "packets_recv": 0,
                    "errors_in": 0,
                    "errors_out": 0
                }
                
                # Parse addresses
                ipv4_list = []
                addr_info = []  # [{"address", "netmask"}, ...] — per-address netmask,
                                 # needed to compute subnets (iface_info["netmask"]
                                 # below only ever keeps the first address's).
                nat_pool_ips = []
                for addr in addrs:
                    if addr.family.name == 'AF_INET' and addr.address in pool_ips:
                        nat_pool_ips.append(addr.address)
                    elif addr.family.name == 'AF_INET':
                        ipv4_list.append(addr.address)
                        addr_info.append({"address": addr.address, "netmask": addr.netmask})
                        if not iface_info["ipv4"]:
                            iface_info["ipv4"] = addr.address
                            iface_info["netmask"] = addr.netmask
                    elif addr.family.name == 'AF_INET6':
                        # Skip link-local IPv6
                        if not addr.address.startswith('fe80::'):
                            iface_info["ipv6"] = addr.address
                    elif addr.family.name == 'AF_LINK' or addr.family.name == 'AF_PACKET':
                        iface_info["mac"] = addr.address
                
                # Get stats if available
                if iface_name in if_stats:
                    stats = if_stats[iface_name]
                    iface_info["is_up"] = stats.isup
                    iface_info["speed"] = stats.speed  # Mbps
                    iface_info["mtu"] = stats.mtu
                
                # Get IO counters if available
                if iface_name in io_counters:
                    io = io_counters[iface_name]
                    iface_info["bytes_sent"] = io.bytes_sent
                    iface_info["bytes_recv"] = io.bytes_recv
                    iface_info["packets_sent"] = io.packets_sent
                    iface_info["packets_recv"] = io.packets_recv
                    iface_info["errors_in"] = io.errin
                    iface_info["errors_out"] = io.errout
                
                # Compatibility fields for module frontends
                iface_info["state"] = "up" if iface_info["is_up"] else "down"
                iface_info["addresses"] = ipv4_list
                iface_info["secondary_ips"] = ipv4_list[1:]
                iface_info["addr_info"] = addr_info
                iface_info["nat_pool_ips"] = nat_pool_ips

                interfaces.append(iface_info)
            
            # Sort: up interfaces first, then by name
            interfaces.sort(key=lambda x: (not x['is_up'], x['name']))
            
        except Exception as e:
            logger.error(f"Error getting network interfaces: {e}")
        
        return interfaces
    


class NetplanService:
    """Netplan configuration, read and written by madmind (2.33.0,
    madmind/src/network.rs): /etc/netplan is root's."""

    @staticmethod
    async def read_netplan_config() -> Dict:
        """Every netplan file merged, in netplan's order. Files holding
        credentials (Wi-Fi, 802.1X) are not returned by madmind."""
        if not YAML_AVAILABLE:
            return {}
        merged = {"network": {"version": 2, "ethernets": {}}}
        try:
            reply = await get_client().call("netplan_read")
        except MadmindError as e:
            logger.error(f"Netplan files not read: {e}")
            return merged
        for entry in reply.get("files", []):
            try:
                net = (yaml.safe_load(entry["content"]) or {}).get("network") or {}
                merged["network"]["ethernets"].update(net.get("ethernets") or {})
                if "renderer" in net:
                    merged["network"]["renderer"] = net["renderer"]
            except (yaml.YAMLError, AttributeError, TypeError, ValueError) as e:
                logger.error(f"Error reading {entry.get('name')}: {e}")
        return merged

    @staticmethod
    async def get_all_interface_configs() -> Dict[str, Dict]:
        """Interface name -> its netplan configuration, simplified."""
        config = await NetplanService.read_netplan_config()
        ethernets = config.get("network", {}).get("ethernets", {})
        return {name: NetplanService._parse_interface_config(c or {}) for name, c in ethernets.items()}

    @staticmethod
    def _parse_interface_config(config: Dict) -> Dict:
        """Parse netplan interface config into simplified format."""
        result = {
            "dhcp4": config.get("dhcp4", False),
            "dhcp6": config.get("dhcp6", False),
            "addresses": config.get("addresses", []),
            "gateway4": None,
            "dns_servers": [],
            "dns_search": [],
            "mtu": config.get("mtu"),
            "optional": config.get("optional", False)
        }
        
        # Handle routes for gateway
        routes = config.get("routes", [])
        for route in routes:
            if route.get("to") == "default" or route.get("to") == "0.0.0.0/0":
                result["gateway4"] = route.get("via")
                break
        
        # Legacy gateway4 field
        if not result["gateway4"] and "gateway4" in config:
            result["gateway4"] = config["gateway4"]
        
        # DNS nameservers
        nameservers = config.get("nameservers", {})
        result["dns_servers"] = nameservers.get("addresses", [])
        result["dns_search"] = nameservers.get("search", [])
        
        return result
    
    @staticmethod
    async def get_interface_config(interface: str) -> Optional[Dict]:
        """Get netplan config for a specific interface."""
        return (await NetplanService.get_all_interface_configs()).get(interface)

    @staticmethod
    async def set_interface_config(
        interface: str,
        dhcp4: bool = True,
        addresses: List[str] = None,
        gateway: str = None,
        dns_servers: List[str] = None,
        mtu: int = None
    ) -> Tuple[bool, str]:
        """
        madmind writes 99-madmin-{interface}.yaml and checks it with `netplan
        generate`; a file netplan refuses is put back as it was.

        Returns:
            Tuple of (success, message)
        """
        params: Dict = {"interface": interface, "dhcp4": bool(dhcp4)}
        if not dhcp4:
            params.update(addresses=addresses or [], gateway=gateway or None, dns_servers=dns_servers or [])
        if mtu:
            params["mtu"] = int(mtu)
        try:
            await get_client().call("netplan_set", params, timeout=90.0)
        except MadmindError as e:
            return False, e.message
        return True, f"Configuration saved to 99-madmin-{interface}.yaml"

    @staticmethod
    async def apply_netplan() -> Tuple[bool, str]:
        """`netplan apply`, by madmind. Returns (success, message)."""
        try:
            await get_client().call("netplan_apply", timeout=220.0)
        except MadmindError as e:
            return False, e.message
        return True, "Configuration applied successfully"

    @staticmethod
    async def delete_interface_config(interface: str) -> Tuple[bool, str]:
        """Delete MADMIN's netplan file of an interface (never another's)."""
        try:
            reply = await get_client().call("netplan_delete", {"interface": interface})
        except MadmindError as e:
            return False, e.message
        if not reply.get("changed"):
            return False, f"No MADMIN config found for {interface}"
        return True, f"Deleted 99-madmin-{interface}.yaml"


network_service = NetworkService()
netplan_service = NetplanService()
