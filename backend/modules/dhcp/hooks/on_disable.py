"""
DHCP Module - on_disable Hook

Executed when the module is deactivated:
1. An empty configuration to madmind, Kea stopped: no subnet left in
   kea-dhcp4.conf, and madmind no longer starts Kea at boot
2. madmind (module_task) stops and disables Kea (and isc-dhcp-server, from
   before 2.24.0)

Does NOT remove:
- /etc/kea/ directory
- Lease files
- apt packages
"""
import logging

logger = logging.getLogger(__name__)

_EMPTY = {"running": False, "subnets": [], "options": []}


async def run():
    """on_disable hook for DHCP module."""
    from core.madmind.client import MadmindError, get_client
    from core.madmind.modules import module_task

    logger.info("Running DHCP on_disable hook")
    try:
        reply = await get_client().call("dhcp_apply", _EMPTY, timeout=300.0)
        if reply.get("error"):
            logger.warning(f"DHCP: empty configuration: {reply['error']}")
        else:
            logger.info("DHCP: empty configuration written, Kea stopped by madmind")
    except MadmindError as e:
        logger.warning(f"DHCP: empty configuration not sent to madmind: {e}")
    done = await module_task("dhcp", "purge")
    logger.info("DHCP on_disable complete")
    return done
