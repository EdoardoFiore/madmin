"""
DNS Module - on_disable Hook

Executed when the module is deactivated:
1. An empty configuration to madmind, named stopped: no zone left in
   named.conf.local, zone files removed, and madmind no longer starts named
   at boot
2. Stop and disable bind9 service
(port 53 closes with the module: the ruleset has only active modules)

Does NOT remove:
- /etc/bind/ directory
- apt packages
"""
import subprocess
import logging

logger = logging.getLogger(__name__)

_EMPTY = {"running": False, "options": {"mode": "recursive", "allow_query": ["localnets"]}, "zones": []}


async def run():
    """on_disable hook for DNS module."""
    logger.info("Running DNS on_disable hook")

    try:
        from core.madmind.client import get_client
        reply = await get_client().call("dns_apply", _EMPTY, timeout=300.0)
        if reply.get("error"):
            logger.warning(f"DNS: empty configuration: {reply['error']}")
        else:
            logger.info("DNS: empty configuration written, named stopped by madmind")
    except Exception as e:
        logger.warning(f"DNS: empty configuration not sent to madmind: {e}")

    # Stop and disable named (also an instance started outside madmind)
    for svc in ["named", "bind9"]:
        try:
            subprocess.run(
                ["systemctl", "stop", svc],
                capture_output=True, text=True, timeout=15
            )
        except Exception:
            pass

        try:
            subprocess.run(
                ["systemctl", "disable", svc],
                capture_output=True, text=True, timeout=60
            )
        except Exception:
            pass

    logger.info("bind9/named stopped and disabled")

    logger.info("DNS on_disable complete")
    return True
