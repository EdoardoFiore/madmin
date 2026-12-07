"""
strongSwan Module - on_disable Hook

Executed when the module is deactivated:
1. Unload MADMIN's connections and keys through madmind (empty ipsec_apply)
2. Remove swanctl files left by versions before 2.21.0 (madmin_*.conf)
3. Stop strongswan service

Does NOT remove:
- Certificates (/etc/swanctl/x509*, /etc/swanctl/private/)
- /etc/swanctl/ directory structure
- charon-systemd.conf logging config
- IP forwarding sysctl config
- apt packages
"""
import subprocess
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


async def run():
    """on_disable hook for strongSwan module."""
    logger.info("Running strongSwan on_disable hook")
    
    # 1. An empty set: madmind terminates and unloads every connection of
    #    MADMIN's (and its keys); charon's other connections stay
    try:
        from core.madmind.client import get_client
        await get_client().call("ipsec_apply", {"connections": []}, timeout=120.0)
        logger.info("IPsec connections unloaded")
    except Exception as e:
        logger.warning(f"IPsec connections not unloaded: {e}")

    # 2. Leftovers of the versions that wrote swanctl files (before 2.21.0)
    conf_dir = Path("/etc/swanctl/conf.d")
    if conf_dir.exists():
        for conf_file in conf_dir.glob("madmin_*.conf"):
            try:
                conf_file.unlink()
                logger.info(f"Removed {conf_file}")
            except Exception as e:
                logger.warning(f"Failed to remove {conf_file}: {e}")
    try:
        from config import get_settings
        (Path(get_settings().data_dir) / "strongswan" / "madmind").unlink(missing_ok=True)
    except Exception as e:
        logger.warning(f"Migration marker not removed: {e}")

    # 3. Stop strongswan service (don't disable — might be re-activated)
    try:
        subprocess.run(
            ['systemctl', 'stop', 'strongswan'],
            capture_output=True,
            text=True, timeout=60
        )
        logger.info("strongswan service stopped")
    except Exception as e:
        logger.warning(f"Failed to stop strongswan: {e}")
    
    logger.info("strongSwan on_disable complete")
    return True




