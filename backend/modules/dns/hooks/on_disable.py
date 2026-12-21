"""
DNS Module - on_disable Hook

Executed when the module is deactivated:
1. An empty configuration to madmind, named stopped: no zone left in
   named.conf.local, zone files removed, and madmind no longer starts named
   at boot
2. madmind (module_task) stops and disables named, also one started outside it
(port 53 closes with the module: the ruleset has only active modules)

Does NOT remove:
- /etc/bind/ directory
- apt packages
"""
import logging

logger = logging.getLogger(__name__)

_EMPTY = {"running": False, "options": {"mode": "recursive", "allow_query": ["localnets"]}, "zones": []}


async def run():
    """on_disable hook for DNS module."""
    from core.madmind.client import MadmindError, get_client
    from core.madmind.modules import module_task

    logger.info("Running DNS on_disable hook")
    try:
        reply = await get_client().call("dns_apply", _EMPTY, timeout=300.0)
        if reply.get("error"):
            logger.warning(f"DNS: empty configuration: {reply['error']}")
        else:
            logger.info("DNS: empty configuration written, named stopped by madmind")
    except MadmindError as e:
        logger.warning(f"DNS: empty configuration not sent to madmind: {e}")
    done = await module_task("dns", "purge")
    logger.info("DNS on_disable complete")
    return done
