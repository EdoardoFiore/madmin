"""
OpenVPN Module - on_disable Hook

Executed when the module is deactivated:
1. Stop and disable the openvpn-server@/openvpn-client@ units of MADMIN instances
2. Remove all iptables chains (instance, group, module)
3. Remove the generated config files of MADMIN instances (.conf, CCD)

Only what the module's own rows name is touched: OpenVPN units and files
created outside MADMIN are left alone.

Does NOT remove:
- /etc/openvpn/server/*/pki/ directories (PKI is irrecoverable)
- /etc/openvpn/server/ directory itself
- IP forwarding sysctl config
- apt packages
"""
import shutil
import subprocess
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

SERVER_DIR = Path("/etc/openvpn/server")
CLIENT_DIR = Path("/etc/openvpn/client")


async def run(session=None):
    """on_disable hook for OpenVPN module."""
    logger.info("Running OpenVPN on_disable hook")

    instances = await _madmin_instances(session)

    # 1. Stop and disable the MADMIN units
    for instance_id, direction in instances:
        service = f"openvpn-{'client' if direction == 'client' else 'server'}@{instance_id}"
        try:
            subprocess.run(["systemctl", "stop", service], capture_output=True, timeout=60)
            subprocess.run(["systemctl", "disable", service], capture_output=True, timeout=60)
            logger.info(f"Stopped and disabled service: {service}")
        except Exception as e:
            logger.warning(f"Error stopping {service}: {e}")

    # 2. Remove all OpenVPN iptables chains
    _cleanup_iptables_chains()

    # 3. Remove generated config files but KEEP PKI
    for instance_id, direction in instances:
        base = CLIENT_DIR if direction == "client" else SERVER_DIR
        conf_file = base / f"{instance_id}.conf"
        try:
            conf_file.unlink(missing_ok=True)
            logger.info(f"Removed config: {conf_file}")
        except Exception as e:
            logger.warning(f"Failed to remove {conf_file}: {e}")
        ccd_dir = base / instance_id / "ccd"
        if ccd_dir.is_dir() and not ccd_dir.is_symlink():
            try:
                shutil.rmtree(ccd_dir)
                logger.info(f"Removed CCD directory: {ccd_dir}")
            except Exception as e:
                logger.warning(f"Failed to remove {ccd_dir}: {e}")
        if (base / instance_id / "pki").exists():
            logger.info(f"Preserving PKI directory: {base / instance_id / 'pki'}")

    logger.info("OpenVPN on_disable complete")
    return True


async def _madmin_instances(session) -> list:
    """(id, direction) of the module's instances with a valid id (none without a session)."""
    if session is None:
        logger.warning("No DB session: OpenVPN units and files left in place")
        return []
    from sqlalchemy import select
    from modules.openvpn.models import OvpnInstance
    from modules.openvpn.service import check_instance_id
    out = []
    try:
        rows = (await session.execute(select(OvpnInstance.id, OvpnInstance.direction))).all()
        for instance_id, direction in rows:
            try:
                out.append((check_instance_id(instance_id), direction))
            except (ValueError, TypeError):
                logger.warning(f"Skipping invalid instance id {instance_id!r}")
    except Exception as e:
        logger.warning(f"Cannot read OpenVPN instances: {e}")
    return out


def _cleanup_iptables_chains():
    """Remove all OpenVPN-related iptables chains from all tables."""
    for table in ["filter", "nat"]:
        try:
            result = subprocess.run(
                ["iptables", "-w", "-t", table, "-L", "-n"],
                capture_output=True, text=True, timeout=30
            )
            
            chains_to_remove = []
            for line in result.stdout.split('\n'):
                if line.startswith('Chain '):
                    chain_name = line.split()[1]
                    if chain_name.startswith(('OVPN_', 'MOD_OVPN_')):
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
