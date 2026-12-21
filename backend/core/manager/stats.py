"""
Resource and traffic history for the manager (report.stats_history, every
15 minutes, and report.stats_detail, when the manager asks).

The same data as the MADMIN dashboard graphs (system_stats_history and
network_traffic_history, one sample a minute, kept 24 hours), averaged down
to at most `max_points` points. Read only: nothing on the instance changes.

Columns rather than rows, to keep the report small:

    {"hours": 6,
     "system": {"t": [iso...], "cpu": [...], "ram": [...], "disk": [...],
                "ram_total": bytes, "disk_total": bytes},
     "network": {"eth0": {"t": [iso...], "rx": [bytes/s...], "tx": [...]}, ...}}
"""
import logging
import math
from typing import List, Optional

logger = logging.getLogger(__name__)


def _chunks(rows: List[dict], max_points: int) -> List[List[dict]]:
    """Consecutive groups, so that len(result) <= max_points."""
    step = max(1, math.ceil(len(rows) / max_points))
    return [rows[i:i + step] for i in range(0, len(rows), step)]


def _avg(group: List[dict], key: str, digits: int = 1) -> float:
    return round(sum(float(r.get(key) or 0) for r in group) / len(group), digits)


def _system(rows: List[dict], max_points: int) -> dict:
    out = {"t": [], "cpu": [], "ram": [], "disk": [],
           "ram_total": rows[-1].get("ram_total", 0) if rows else 0,
           "disk_total": rows[-1].get("disk_total", 0) if rows else 0}
    for group in _chunks(rows, max_points):
        out["t"].append(group[-1]["timestamp"])
        out["cpu"].append(_avg(group, "cpu"))
        out["ram"].append(_avg(group, "ram"))
        out["disk"].append(_avg(group, "disk"))
    return out


def _network(rows: List[dict], max_points: int) -> dict:
    by_iface: dict = {}
    for r in rows:
        by_iface.setdefault(r["interface"], []).append(r)
    out = {}
    for iface, iface_rows in sorted(by_iface.items()):
        series = {"t": [], "rx": [], "tx": []}
        for group in _chunks(iface_rows, max_points):
            series["t"].append(group[-1]["timestamp"])
            series["rx"].append(_avg(group, "rx_rate", 0))
            series["tx"].append(_avg(group, "tx_rate", 0))
        out[iface] = series
    return out


async def history(hours: int, max_points: int) -> Optional[dict]:
    """The last `hours` (1-24), None when the history cannot be read."""
    from core.database import async_session_maker
    from core.system.service import get_network_traffic_history, get_stats_history

    try:
        async with async_session_maker() as session:
            system = await get_stats_history(session, hours)
            network = await get_network_traffic_history(session, hours)
    except Exception as e:
        logger.warning("Manager: stats history not readable: %s", e)
        return None
    return {"hours": hours, "system": _system(system, max_points), "network": _network(network, max_points)}
