"""
WireGuard Module - on_disable Hook

Deactivating the module removes everything WireGuard on this machine, as if
the module had never been activated (by design: the module owns WireGuard):
1. madmind drops its interfaces (an empty wg_apply, also forgotten at its
   next start)
2. madmind purges the rest (module_task): every other WireGuard interface and
   wg-quick@ unit, every file in /etc/wireguard, the sysctl file versions
   before 2.31.0 wrote

Its firewall goes with the module: the core builds the ruleset from the
active modules only.

The deactivation exports the whole configuration first and stops if that
export fails, so the archive is the way back.

Kept: the /etc/wireguard directory (owned by wireguard-tools), net.ipv4.ip_forward
(MADMIN's own sysctl, needed by the firewall), apt packages.
"""
import logging

logger = logging.getLogger(__name__)


async def run():
    """on_disable hook for WireGuard module."""
    from core.madmind.client import MadmindError, get_client
    from core.madmind.modules import module_task

    logger.info("Running WireGuard on_disable hook")
    try:
        await get_client().call("wg_apply", {"interfaces": []}, timeout=60.0)
    except MadmindError as e:
        logger.warning(f"madmind did not drop its WireGuard interfaces: {e}")
    done = await module_task("wireguard", "purge")
    try:
        from modules.wireguard.sync import _marker
        _marker().unlink(missing_ok=True)
    except OSError as e:
        logger.warning(f"WireGuard marker not removed: {e}")
    logger.info("WireGuard on_disable complete")
    return done
