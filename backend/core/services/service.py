"""
MADMIN Systemd Service Manager

The state of MADMIN's own unit and its restart. The state is read with
systemctl (no privilege needed), the restart is asked to madmind
(`madmin_restart`, 2.33.0), which knows that one unit only.
"""
import asyncio
import logging

from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

ALLOWED_SERVICES = ("madmin.service",)


def normalize(service_name: str) -> str:
    return service_name if service_name.endswith(".service") else f"{service_name}.service"


def is_allowed(service_name: str) -> bool:
    return normalize(service_name) in ALLOWED_SERVICES


async def _systemctl(*args: str) -> str:
    proc = await asyncio.create_subprocess_exec(
        "systemctl", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 10)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "unknown"
    return out.decode(errors="replace").strip()


async def get_status(service_name: str) -> dict:
    service = normalize(service_name)
    try:
        status, enabled = await asyncio.gather(_systemctl("is-active", service), _systemctl("is-enabled", service))
    except OSError as e:
        return {"service": service, "active": False, "status": "unknown", "enabled": False, "error": str(e)}
    return {"service": service, "active": status == "active", "status": status, "enabled": enabled == "enabled"}


async def restart_madmin(delay: float = 0.0) -> None:
    """Queue the restart of MADMIN (madmind restarts with it). `delay`: time
    for the HTTP response to leave first."""
    await asyncio.sleep(delay)
    try:
        await get_client().call("madmin_restart")
    except MadmindError as e:
        logger.error(f"MADMIN not restarted: {e}")
        raise
