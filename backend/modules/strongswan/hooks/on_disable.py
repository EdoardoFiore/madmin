"""
strongSwan Module - on_disable Hook

Executed when the module is deactivated:
1. Unload MADMIN's connections and keys through madmind (empty ipsec_apply)
2. madmind (module_task) removes the swanctl files left by versions before
   2.21.0 (madmin_*.conf) and the sysctl file of those before 2.31.0, and
   stops strongswan (not disabled: the module might be activated again)

Does NOT remove:
- Certificates (/etc/swanctl/x509*, /etc/swanctl/private/)
- /etc/swanctl/ directory structure
- charon-systemd.conf logging config
- net.ipv4.ip_forward (MADMIN's own sysctl)
- apt packages
"""
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


async def run():
    """on_disable hook for strongSwan module."""
    from core.madmind.client import MadmindError, get_client
    from core.madmind.modules import module_task

    logger.info("Running strongSwan on_disable hook")
    # madmind terminates and unloads every connection of MADMIN's (and its
    # keys); charon's other connections go with the service
    try:
        await get_client().call("ipsec_apply", {"connections": []}, timeout=120.0)
        logger.info("IPsec connections unloaded")
    except MadmindError as e:
        logger.warning(f"IPsec connections not unloaded: {e}")
    done = await module_task("strongswan", "purge")
    try:
        from config import get_settings
        (Path(get_settings().data_dir) / "strongswan" / "madmind").unlink(missing_ok=True)
    except OSError as e:
        logger.warning(f"Migration marker not removed: {e}")
    logger.info("strongSwan on_disable complete")
    return done
