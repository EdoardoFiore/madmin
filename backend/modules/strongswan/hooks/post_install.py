"""
IPsec VPN Module - Post-install Hook

madmind (module_task) writes charon's log settings, disables the legacy
strongswan-starter and enables and restarts strongswan.service. Connections
and keys are loaded by madmind over VICI (sync.py). IP forwarding is
MADMIN's own sysctl.
"""


async def run():
    """Post-install hook for the IPsec module."""
    from core.madmind.modules import module_task
    return await module_task("strongswan", "setup")
