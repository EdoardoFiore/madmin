"""
A module's activation, takeover from an older release and deactivation on the
system, done by madmind (`module_task`, madmind/src/lifecycle.rs): units,
directories and files around the service. The module is named, never a path
or a command.
"""
import logging
from typing import Iterable

from .client import MadmindError, get_client

logger = logging.getLogger(__name__)


async def module_task(module: str, action: str, interfaces: Iterable[str] = ()) -> bool:
    """`action`: setup, migrate or purge. True when everything was done; what
    was not is logged, and the rest was done anyway."""
    params = {"module": module, "action": action}
    if interfaces:
        params["interfaces"] = list(interfaces)
    try:
        reply = await get_client().call("module_task", params, timeout=300.0)
    except MadmindError as e:
        logger.error(f"{module} {action}: not done by madmind: {e}")
        return False
    for done in reply.get("done", []):
        logger.info(f"{module} {action}: {done}")
    for warning in reply.get("warnings", []):
        logger.warning(f"{module} {action}: {warning}")
    return not reply.get("warnings")
