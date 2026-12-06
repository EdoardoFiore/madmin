"""
WireGuard Module - on_disable Hook

Executed when the module is deactivated:
1. Stop the WireGuard interfaces of MADMIN instances
2. Remove all iptables chains (instance, group, client, module)
3. Remove the config files of MADMIN instances from /etc/wireguard/

Only what the module's own rows name is touched: tunnels and .conf files
created outside MADMIN stay up and on disk.

Does NOT remove:
- /etc/wireguard/ directory itself (post_install recreates it)
- IP forwarding sysctl config (shared, innocuous)
- apt packages (always pre-installed)
"""
import subprocess
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

WG_DIR = Path("/etc/wireguard")


async def run(session=None):
    """on_disable hook for WireGuard module."""
    logger.info("Running WireGuard on_disable hook")

    interfaces = await _madmin_interfaces(session)

    # 1. Stop the MADMIN interfaces
    for iface in interfaces:
        logger.info(f"Stopping WireGuard interface: {iface}")
        try:
            subprocess.run(["wg-quick", "down", iface], capture_output=True, timeout=60)
        except Exception as e:
            logger.warning(f"Error stopping {iface}: {e}")

    # 2. Remove all WireGuard iptables chains
    _cleanup_iptables_chains()

    # 3. Remove the MADMIN config files
    for iface in interfaces:
        conf_file = WG_DIR / f"{iface}.conf"
        try:
            conf_file.unlink(missing_ok=True)
            logger.info(f"Removed config: {conf_file}")
        except Exception as e:
            logger.warning(f"Failed to remove {conf_file}: {e}")

    logger.info("WireGuard on_disable complete")
    return True


async def _madmin_interfaces(session) -> list:
    """The valid interface names of the module's instances (none without a session)."""
    if session is None:
        logger.warning("No DB session: WireGuard interfaces and files left in place")
        return []
    from sqlalchemy import select
    from modules.wireguard.models import WgInstance
    from modules.wireguard.service import check_wg_interface
    names = []
    try:
        for (iface,) in (await session.execute(select(WgInstance.interface))).all():
            try:
                names.append(check_wg_interface(iface))
            except (ValueError, TypeError):
                logger.warning(f"Skipping invalid interface name {iface!r}")
    except Exception as e:
        logger.warning(f"Cannot read WireGuard instances: {e}")
    return names


def _cleanup_iptables_chains():
    """Remove all WireGuard-related iptables chains from all tables."""
    for table in ["filter", "nat"]:
        try:
            result = subprocess.run(
                ["iptables", "-w", "-t", table, "-L", "-n"],
                capture_output=True,
                text=True, timeout=30
            )
            
            chains_to_remove = []
            for line in result.stdout.split('\n'):
                # Match WG_*, MOD_WG_*, WG_GRP_*, WG_CLI_*
                if line.startswith('Chain '):
                    chain_name = line.split()[1]
                    if chain_name.startswith(('WG_', 'MOD_WG_')):
                        chains_to_remove.append(chain_name)
            
            # Remove references first, then flush and delete
            for chain in chains_to_remove:
                _remove_references_to_chain(table, chain)
                subprocess.run(["iptables", "-w", "-t", table, "-F", chain], capture_output=True, timeout=30)
            
            for chain in chains_to_remove:
                subprocess.run(["iptables", "-w", "-t", table, "-X", chain], capture_output=True, timeout=30)
                logger.info(f"Removed chain: {chain} ({table})")
                
        except Exception as e:
            logger.warning(f"Error cleaning up {table} table: {e}")


def _remove_references_to_chain(table: str, chain_name: str):
    """Remove all jump rules pointing to a chain."""
    try:
        result = subprocess.run(
            ["iptables", "-w", "-t", table, "-S"],
            capture_output=True,
            text=True, timeout=30
        )
        
        for line in result.stdout.split('\n'):
            if f"-j {chain_name}" in line and line.startswith('-A '):
                parts = line.split()
                delete_cmd = ["iptables", "-w", "-t", table] + ["-D" if p == "-A" else p for p in parts]
                subprocess.run(delete_cmd, capture_output=True, timeout=30)
    except Exception as e:
        logger.debug(f"Error removing references to {chain_name}: {e}")
