"""
The machine MADMIN runs on, through madmind (madmind-api/src/host.rs):
MADMIN's update, OS packages, reboot, OpenSSH for the manager's support access
(`task`), what only root can read of the OS (`query`) and the updater's own
files (`state`). An action is named with its typed values, never a command.
"""
from typing import Optional

from .client import get_client

_TASK_TIMEOUTS = {"refresh": 960.0, "update": 330.0}


async def task(action: str, **values) -> dict:
    """{changed, unit, services, reboot_at, kernel_trial}; MadmindError with
    code "busy" when another job has to end first."""
    return await get_client().call("host_task", {"action": action, **values},
                                   timeout=_TASK_TIMEOUTS.get(action, 230.0))


async def query(what: str) -> dict:
    """{installed, success, output, error} of `sshd`, `needrestart` or `upgrades`."""
    return await get_client().call("host_query", {"what": what}, timeout=150.0)


async def state(job: Optional[str] = None) -> dict:
    """{update, kernel, job}: each the updater's JSON, None when there is none."""
    return await get_client().call("host_state", {"job": job})
