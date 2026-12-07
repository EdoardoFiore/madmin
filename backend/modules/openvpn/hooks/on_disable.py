"""
OpenVPN Module - on_disable Hook

Deactivating the module removes everything OpenVPN on this machine, as if
the module had never been activated (by design: the module owns OpenVPN):
1. An empty set to madmind (it stops MADMIN's instances and forgets them, so
   it does not start them again at boot); then stop and disable every
   openvpn-server@, openvpn-client@ and openvpn@ unit
2. Empty /etc/openvpn/server and /etc/openvpn/client (configs, CCD, PKI,
   easy-rsa) and remove /etc/openvpn/*.conf
3. Remove logs, status files and management sockets, and the sysctl file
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
                 ("/run/openvpn", "mgmt_*.sock")]
SYSCTL_FILE = Path("/etc/sysctl.d/99-openvpn.conf")
UNIT_PATTERNS = ["openvpn-server@*", "openvpn-client@*", "openvpn@*"]


async def run():
    """on_disable hook for OpenVPN module."""
    logger.info("Running OpenVPN on_disable hook")

    try:
        from core.madmind.client import get_client
        await get_client().call("ovpn_apply", {"instances": []}, timeout=300.0)
        logger.info("OpenVPN instances removed from madmind")
    except Exception as e:
        logger.warning(f"OpenVPN instances not removed from madmind: {e}")
    _disable_units()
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




