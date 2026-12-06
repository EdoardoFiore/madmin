"""
OpenVPN Module - on_disable Hook

Deactivating the module removes everything OpenVPN on this machine, as if
the module had never been activated (by design: the module owns OpenVPN):
1. Stop and disable every openvpn-server@, openvpn-client@ and openvpn@ unit
2. Remove all iptables chains (instance, group, module)
3. Empty /etc/openvpn/server and /etc/openvpn/client (configs, CCD, PKI,
   easy-rsa) and remove /etc/openvpn/*.conf
4. Remove logs, status files and management sockets, and the sysctl file
   written by post_install

The PKI is irrecoverable: the deactivation exports the whole configuration
(PKI included, as irrecoverable files) first and stops if that export fails,
so the archive is the way back.

Kept: the directories and scripts owned by the openvpn package
(/etc/openvpn/update-resolv-conf...), net.ipv4.ip_forward (MADMIN's own
sysctl, needed by the firewall), apt packages.
"""
import logging
import shutil
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

OPENVPN_DIR = Path("/etc/openvpn")
EMPTIED_DIRS = [Path("/etc/openvpn/server"), Path("/etc/openvpn/client"), Path("/var/log/openvpn")]
RUNTIME_GLOBS = [("/run/openvpn-server", "status-*"), ("/run/openvpn-client", "status-*"),
                 ("/var/run/openvpn", "mgmt_*.sock")]
SYSCTL_FILE = Path("/etc/sysctl.d/99-openvpn.conf")
UNIT_PATTERNS = ["openvpn-server@*", "openvpn-client@*", "openvpn@*"]


async def run():
    """on_disable hook for OpenVPN module."""
    logger.info("Running OpenVPN on_disable hook")

    _disable_units()
    _cleanup_iptables_chains()
    for d in EMPTIED_DIRS:
        _empty_dir(d)
    for conf in OPENVPN_DIR.glob("*.conf") if OPENVPN_DIR.is_dir() else []:
        _remove(conf)
    for base, pattern in RUNTIME_GLOBS:
        for f in Path(base).glob(pattern) if Path(base).is_dir() else []:
            _remove(f)
    _remove(SYSCTL_FILE)

    logger.info("OpenVPN on_disable complete")
    return True


def _disable_units():
    """Stop and disable every OpenVPN instance unit (loaded or only enabled)."""
    units = set()
    for args in (["list-units", "--all"], ["list-unit-files"]):
        try:
            out = subprocess.run(["systemctl", *args, "--plain", "--no-legend", *UNIT_PATTERNS],
                                 capture_output=True, text=True, timeout=30).stdout
            units.update(l.split()[0] for l in out.splitlines() if l.split() and "@." not in l.split()[0])
        except Exception as e:
            logger.warning(f"Cannot list OpenVPN units: {e}")
    for unit in sorted(units):
        subprocess.run(["systemctl", "disable", "--now", unit], capture_output=True, timeout=60)
        logger.info(f"Stopped and disabled {unit}")


def _empty_dir(directory: Path):
    """Remove every entry of directory, keeping the directory itself."""
    if not directory.is_dir():
        return
    for entry in directory.iterdir():
        _remove(entry)


def _remove(path: Path):
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
        else:
            return
        logger.info(f"Removed {path}")
    except Exception as e:
        logger.warning(f"Failed to remove {path}: {e}")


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
