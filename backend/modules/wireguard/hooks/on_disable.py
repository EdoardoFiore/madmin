"""
WireGuard Module - on_disable Hook

Deactivating the module removes everything WireGuard on this machine, as if
the module had never been activated (by design: the module owns WireGuard):
1. madmind drops its interfaces (an empty wg_apply, also forgotten at its
   next start), then every other WireGuard interface goes down and any
   wg-quick@ unit is disabled
2. Empty /etc/wireguard/ (every config, MADMIN's or not)
3. Remove the sysctl file written by post_install

Its firewall goes with the module: the core builds the ruleset from the
active modules only.

The deactivation exports the whole configuration first and stops if that
export fails, so the archive is the way back.

Kept: the /etc/wireguard directory (owned by wireguard-tools), net.ipv4.ip_forward
(MADMIN's own sysctl, needed by the firewall), apt packages.
"""
import logging
import shutil
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

WG_DIR = Path("/etc/wireguard")
SYSCTL_FILE = Path("/etc/sysctl.d/99-wireguard.conf")


async def run():
    """on_disable hook for WireGuard module."""
    logger.info("Running WireGuard on_disable hook")

    await _madmind_none()
    _disable_units()
    _bring_down_interfaces()
    _empty_dir(WG_DIR)
    _unlink(SYSCTL_FILE)

    logger.info("WireGuard on_disable complete")
    return True


async def _madmind_none():
    from core.madmind.client import MadmindError, get_client
    try:
        await get_client().call("wg_apply", {"interfaces": []}, timeout=60.0)
    except MadmindError as e:
        logger.warning(f"madmind did not drop its WireGuard interfaces: {e}")
    try:
        from modules.wireguard.sync import _marker
        _marker().unlink(missing_ok=True)
    except Exception as e:
        logger.warning(f"WireGuard marker not removed: {e}")


def _disable_units():
    """Stop and disable every wg-quick@ unit (loaded or only enabled)."""
    units = set()
    for args in (["list-units", "--all"], ["list-unit-files"]):
        try:
            out = subprocess.run(["systemctl", *args, "--plain", "--no-legend", "wg-quick@*"],
                                 capture_output=True, text=True, timeout=30).stdout
            units.update(l.split()[0] for l in out.splitlines() if l.split() and "@." not in l.split()[0])
        except Exception as e:
            logger.warning(f"Cannot list wg-quick units: {e}")
    for unit in sorted(units):
        subprocess.run(["systemctl", "disable", "--now", unit], capture_output=True, timeout=60)
        logger.info(f"Stopped and disabled {unit}")


def _bring_down_interfaces():
    """Every WireGuard interface goes: wg-quick down when it has a config, else ip link del."""
    try:
        out = subprocess.run(["wg", "show", "interfaces"], capture_output=True, text=True, timeout=30).stdout
    except Exception as e:
        logger.warning(f"Cannot list WireGuard interfaces: {e}")
        return
    for iface in out.split():
        if (WG_DIR / f"{iface}.conf").is_file():
            subprocess.run(["wg-quick", "down", iface], capture_output=True, timeout=60)
        # Without a config (or if wg-quick left it up) the link is removed directly
        subprocess.run(["ip", "link", "delete", "dev", iface], capture_output=True, timeout=30)
        logger.info(f"Removed WireGuard interface: {iface}")


def _empty_dir(directory: Path):
    """Remove every entry of directory, keeping the directory itself."""
    if not directory.is_dir():
        return
    for entry in directory.iterdir():
        try:
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
            logger.info(f"Removed {entry}")
        except Exception as e:
            logger.warning(f"Failed to remove {entry}: {e}")


def _unlink(path: Path):
    try:
        path.unlink(missing_ok=True)
    except Exception as e:
        logger.warning(f"Failed to remove {path}: {e}")




