"""
DHCP Module - Post-install Hook

Kea's package starts kea-dhcp4-server with its sample configuration: it is
stopped and its start at boot disabled (madmind starts it, from the
configuration it writes, when the service is enabled). isc-dhcp-server, used
before 2.24.0, is stopped and disabled: never two DHCP servers.
"""
import logging

logger = logging.getLogger(__name__)


def run():
    """Post-installation system configuration for DHCP."""
    logger.info("Running DHCP post-install hook...")
    from modules.dhcp import sync

    sync.migrate_units(force=True)
    logger.info("DHCP post-install completed")
    return True
