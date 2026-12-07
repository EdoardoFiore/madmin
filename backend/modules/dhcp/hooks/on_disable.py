"""
DHCP Module - on_disable Hook

Executed when the module is deactivated:
1. An empty configuration to madmind, Kea stopped: no subnet left in
   kea-dhcp4.conf, and madmind no longer starts Kea at boot
2. Kea (and isc-dhcp-server, from before 2.24.0) stopped and disabled

Does NOT remove:
- /etc/kea/ directory
- Lease files
- apt packages
"""
import subprocess
import logging

logger = logging.getLogger(__name__)

_EMPTY = {"running": False, "subnets": [], "options": []}


async def run():
    """on_disable hook for DHCP module."""
    logger.info("Running DHCP on_disable hook")

    try:
        from core.madmind.client import get_client
        reply = await get_client().call("dhcp_apply", _EMPTY, timeout=300.0)
        if reply.get("error"):
            logger.warning(f"DHCP: empty configuration: {reply['error']}")
        else:
            logger.info("DHCP: empty configuration written, Kea stopped by madmind")
    except Exception as e:
        logger.warning(f"DHCP: empty configuration not sent to madmind: {e}")

    for svc in ["kea-dhcp4-server", "isc-dhcp-server"]:
        try:
            subprocess.run(["systemctl", "disable", "--now", svc], capture_output=True, text=True, timeout=60)
        except Exception as e:
            logger.warning(f"Could not stop/disable {svc}: {e}")

    logger.info("DHCP on_disable complete")
    return True
