"""
MADMIN Services Router

State and restart of MADMIN's own service.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from core.auth.dependencies import require_permission
from core.auth.models import User
from core.concurrency import spawn_background

from . import service as services

router = APIRouter(prefix="/api/services", tags=["Services"])


class ServiceActionResponse(BaseModel):
    success: bool
    message: str


def _check_allowed(service_name: str) -> None:
    if not services.is_allowed(service_name):
        raise HTTPException(403, f"Service '{service_name}' is not in the allowed list")


@router.get("/{service_name}/status")
async def get_service_status(
    service_name: str,
    _user: User = Depends(require_permission("services.manage"))
):
    """State of the service (only MADMIN's own)."""
    _check_allowed(service_name)
    return await services.get_status(service_name)


@router.post("/{service_name}/restart", response_model=ServiceActionResponse)
async def restart_service(
    service_name: str,
    _user: User = Depends(require_permission("services.manage"))
):
    """Restart MADMIN, half a second later: the response leaves first."""
    _check_allowed(service_name)
    spawn_background(services.restart_madmin(0.5), "madmin-restart")
    return ServiceActionResponse(success=True, message="Riavvio in corso...")
