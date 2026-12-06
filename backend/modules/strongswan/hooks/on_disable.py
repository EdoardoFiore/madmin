"""
strongSwan Module - on_disable Hook

Executed when the module is deactivated:
1. Terminate all active IPsec tunnels
2. Remove MADMIN-managed config files (madmin_*.conf)
3. Reload swanctl to clear in-memory state
4. Stop strongswan service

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
    
    # 1. Terminate all active tunnels
    try:
        result = subprocess.run(
            ['swanctl', '--terminate', '--ike', '*'],
            capture_output=True,
            text=True, timeout=30
        )
        if result.returncode == 0:
            logger.info("All tunnels terminated")
        else:
            logger.info(f"Tunnel termination result: {result.stderr.strip()}")
    except FileNotFoundError:
        logger.warning("swanctl not found, skipping tunnel termination")
    except Exception as e:
        logger.warning(f"Failed to terminate tunnels: {e}")
    
    # 2. Remove MADMIN-managed config files only
    conf_dir = Path("/etc/swanctl/conf.d")
    if conf_dir.exists():
        for conf_file in conf_dir.glob("madmin_*.conf"):
            try:
                conf_file.unlink()
                logger.info(f"Removed {conf_file}")
            except Exception as e:
                logger.warning(f"Failed to remove {conf_file}: {e}")
    
    # 3. Reload swanctl to clear in-memory connections
    try:
        subprocess.run(
            ['swanctl', '--load-all'],
            capture_output=True,
            text=True, timeout=30
        )
        logger.info("swanctl configuration reloaded")
    except FileNotFoundError:
        logger.warning("swanctl not found, skipping reload")
    except Exception as e:
        logger.warning(f"Failed to reload swanctl: {e}")
    
    # 4. Stop strongswan service (don't disable — might be re-activated)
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




