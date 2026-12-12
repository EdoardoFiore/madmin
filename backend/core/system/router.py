"""
MADMIN System Router

API endpoints for system statistics.
"""
import asyncio
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from core.database import get_session
from core.auth.dependencies import get_current_user, require_permission
from core.auth.models import User
from core.auth.reauth import Reauth, require_reauth
from core.http import get_client_ip

from .service import (
    system_service, get_stats_history,
    get_network_traffic_history, get_system_alerts
)

router = APIRouter(prefix="/api/system", tags=["System"])


# ── Response Models ────────────────────────────────────────────────────

class CpuStats(BaseModel):
    percent: float
    count: int

class MemoryStats(BaseModel):
    percent: float
    used: int
    total: int

class DiskStats(BaseModel):
    percent: float
    used: int
    total: int

class SystemStatsResponse(BaseModel):
    available: bool
    cpu: Optional[CpuStats] = None
    memory: Optional[MemoryStats] = None
    disk: Optional[DiskStats] = None
    hostname: Optional[str] = None
    os_info: Optional[str] = None
    uptime: Optional[str] = None

class ServiceStatusItem(BaseModel):
    name: str
    status: str
    active: bool

class StatsHistoryItem(BaseModel):
    timestamp: str
    cpu: Optional[float] = None
    ram: Optional[float] = None
    disk: Optional[float] = None
    ram_used: Optional[int] = None
    ram_total: Optional[int] = None
    disk_used: Optional[int] = None
    disk_total: Optional[int] = None

class UptimeResponse(BaseModel):
    uptime: str
    since: Optional[str] = None

class NetworkTrafficInterface(BaseModel):
    interface: str
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int

class AlertItem(BaseModel):
    type: str
    level: str
    message: str


@router.get("/stats")
async def get_system_stats(
    _user: User = Depends(get_current_user),
):
    """
    Get system statistics: CPU, memory and disk usage.

    History for the graphs is written only by the 60s background task: every
    open dashboard polling this endpoint used to add its own rows.
    """
    return system_service.get_stats()


@router.get("/services")
async def get_services_status(
    _user: User = Depends(get_current_user)
):
    """
    Get status of critical system services.
    
    Returns status for PostgreSQL, Nginx, MADMIN, madmind (firewall).
    """
    return system_service.get_services_status()


@router.get("/stats/history")
async def get_stats_history_endpoint(
    hours: int = Query(default=1, ge=1, le=24),
    _user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session)
) -> List[dict]:
    """
    Get historical system stats for graphs.
    
    Args:
        hours: Number of hours to look back (1-24, default 1)
    
    Returns:
        List of stats records with timestamp, cpu, ram, disk
    """
    return await get_stats_history(session, hours)


@router.get("/uptime")
async def get_uptime(
    _user: User = Depends(get_current_user)
):
    """Get system uptime formatted."""
    return system_service.get_uptime()


@router.get("/madmind")
async def get_madmind_status(
    _user: User = Depends(require_permission("settings.view")),
):
    """madmind (MADMIN 2's privileged reconciler): running and answering."""
    from core.madmind import MadmindError, get_client

    try:
        health = await get_client().health()
        return {"available": True, **health}
    except MadmindError as e:
        return {"available": False, "error": e.message}


@router.get("/network")
async def get_network_traffic(
    _user: User = Depends(get_current_user)
):
    """Get current network traffic counters per interface."""
    return system_service.get_network_traffic()


@router.get("/network/history")
async def get_network_traffic_history_endpoint(
    hours: int = Query(default=1, ge=1, le=24),
    interface: Optional[str] = Query(default=None),
    _user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session)
) -> List[dict]:
    """
    Get historical network traffic rates per interface.
    
    Args:
        hours: Time range (1, 6, 24)
        interface: Optional, filter by interface name
    """
    return await get_network_traffic_history(session, hours, interface)


@router.get("/firewall/history")
async def get_firewall_stats_history_endpoint(
    hours: int = Query(default=1, ge=1, le=24),
    _user: User = Depends(require_permission("firewall.view")),
    session: AsyncSession = Depends(get_session)
) -> List[dict]:
    """Firewall activity over time: tracked connections, connections logged
    and blocked packets logged per minute."""
    from .service import get_firewall_stats_history
    return await get_firewall_stats_history(session, hours)


@router.get("/host")
async def get_host_status(_user: User = Depends(get_current_user)) -> dict:
    """Reboot needed (packages, newer kernel), reboot scheduled, kernel on
    trial: what the reboot banner of every page shows."""
    from core.manager.inventory import reboot_status
    return await reboot_status()


@router.post("/reboot")
async def reboot_host(
    data: Reauth,
    request: Request,
    user: User = Depends(require_permission("services.manage")),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Reboot the machine ("Riavvia firewall"), confirmed with the password
    (and the 2FA code). The newest installed kernel boots on trial: without a
    manager it is confirmed here once the machine is healthy again."""
    await require_reauth(session, request, user, data)
    from core.concurrency import spawn_background
    from core.events import service as events
    from core.manager.commands import CommandError
    from core.manager.osactions import check_reboot, reboot
    try:
        await check_reboot()
    except CommandError as e:
        raise HTTPException(409, str(e))

    async def later() -> None:
        # The response leaves first
        await asyncio.sleep(1)
        try:
            await reboot(0, f"riavvio dal pannello ({user.username})")
        except CommandError as e:
            events.system("system.reboot_failed", f"reboot not started: {e}", level="error",
                          actor=user.username)

    events.user("system.reboot", f"reboot of the machine asked by {user.username}", level="warning",
                actor=user.username, client_ip=get_client_ip(request))
    spawn_background(later(), "host-reboot")
    return {"rebooting": True}


@router.get("/alerts")
async def get_alerts(
    _user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session)
) -> List[dict]:
    """
    Get active system alerts.
    Checks CPU, RAM, and backup status.
    """
    return await get_system_alerts(session)


