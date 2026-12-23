"""
Warmup: the first minutes after MADMIN or madmind started.

Automations that install a machine wait for `healthy` on /api/health: it
comes only once both have been up for a while, so not between the restarts
of an update or a reboot.
"""
import math
import time

from core.madmind.client import MadmindError, get_client

WARMUP_S = 300
# /api/health needs no login: madmind is asked at most this often
_ASK_EVERY_S = 5

_started = time.monotonic()
_madmind_started: float | None = None
_asked: float | None = None


async def warmup_remaining() -> int:
    """Seconds before both have been up for WARMUP_S; 0 = warmed up. A madmind
    that does not answer is not counted (GET /api/system/madmind tells it)."""
    global _madmind_started, _asked
    now = time.monotonic()
    if _asked is None or now - _asked >= _ASK_EVERY_S:
        _asked = now
        try:
            _madmind_started = now - (await get_client().call("health", timeout=2))["uptime_s"]
        except MadmindError:
            _madmind_started = None
    last = max(_started, _madmind_started or _started)
    return max(0, math.ceil(last + WARMUP_S - now))
