"""
OpenVPN Module - Post Install Hook

madmind makes the directories the instances need (module_task: the
configurations and the log). IP forwarding is MADMIN's own sysctl.
"""


async def run():
    """Post-install hook for OpenVPN module."""
    from core.madmind.modules import module_task
    return await module_task("openvpn", "setup")
