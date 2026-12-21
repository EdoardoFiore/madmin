"""
Ports the OpenSSH server listens on.

The installer moves SSH off 22 (setup-madmin.sh, MADMIN_SSH_PORT) so common
ports stay free for port forwarding to internal hosts; an operator may move it
again by hand. The port is therefore read from sshd's effective configuration
(`sshd -T`, which also resolves the sshd_config.d drop-ins and is what
Ubuntu's ssh.socket generator uses), never assumed.
"""
import asyncio
import logging
import time
from typing import List, Optional, Tuple

from core.madmind import host
from core.madmind.client import MadmindError

logger = logging.getLogger(__name__)

# Port sshd uses when the configuration cannot be read
SSH_DEFAULT_PORT = 22
_CACHE_TTL = 30.0

_cache: Optional[Tuple[float, List[int]]] = None
_lock = asyncio.Lock()


def parse_sshd_ports(output: str) -> List[int]:
    """`port N` lines of `sshd -T` output, sorted and without duplicates."""
    ports = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].lower() == "port" and parts[1].isdigit():
            port = int(parts[1])
            if 1 <= port <= 65535:
                ports.add(port)
    return sorted(ports)


async def _read_ssh_ports() -> List[int]:
    try:
        reply = await host.query("sshd")        # its host keys are root's
    except MadmindError as e:
        logger.warning("sshd -T not read (%s): assuming port %d", e, SSH_DEFAULT_PORT)
        return [SSH_DEFAULT_PORT]
    if not reply["installed"]:
        return []  # OpenSSH server not installed: no SSH port to protect
    ports = parse_sshd_ports(reply["output"]) if reply["success"] else []
    if not ports:
        logger.warning("sshd -T returned no port (%s): assuming port %d", reply["error"][:200], SSH_DEFAULT_PORT)
        return [SSH_DEFAULT_PORT]
    return ports


async def ssh_ports() -> List[int]:
    """Ports sshd listens on ([] if it is not installed), cached for a few
    seconds."""
    global _cache
    async with _lock:
        now = time.monotonic()
        if _cache is None or now - _cache[0] >= _CACHE_TTL:
            _cache = (now, await _read_ssh_ports())
        return list(_cache[1])
