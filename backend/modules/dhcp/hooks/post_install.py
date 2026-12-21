"""
DHCP Module - Post-install Hook

Kea's package starts kea-dhcp4-server with its sample configuration: madmind
stops it and disables its start at boot (module_task); madmind starts it,
from the configuration it writes, when the service is enabled.
isc-dhcp-server, used before 2.24.0, is stopped and disabled: never two DHCP
servers.
"""


async def run():
    """Post-install hook for DHCP module."""
    from modules.dhcp import sync
    return await sync.migrate_units(force=True)
