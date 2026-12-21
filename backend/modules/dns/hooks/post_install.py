"""
DNS Module - Post-install Hook

The bind9 package starts named with its sample configuration: madmind stops
it and disables its start at boot (module_task). madmind starts named, from
the configuration it writes (dns_apply), when the service is enabled.
"""


async def run():
    """Post-install hook for DNS module."""
    from core.madmind.modules import module_task
    return await module_task("dns", "setup")
