"""Configuration versions API: history, diff, restore (rollback N)."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.auth.dependencies import require_permission
from core.auth.models import User
from core.database import get_session
from core.versions import service
from core.versions.models import ConfigVersion

router = APIRouter(prefix="/api/config/versions", tags=["Config versions"])


def _head(v: ConfigVersion) -> dict:
    return {
        "number": v.number,
        "created_at": v.created_at,
        "author": v.author,
        "kind": v.kind,
        "message": v.message,
        "parent": v.parent,
        "state_hash": v.state_hash,
        "summary": v.summary,
        "status": v.status,
        "confirm_mode": v.confirm_mode,
        "confirm_deadline": v.confirm_deadline,
        "confirmed_at": v.confirmed_at,
    }


async def _get(session: AsyncSession, number: int) -> ConfigVersion:
    v = await session.get(ConfigVersion, number)
    if v is None:
        raise HTTPException(status_code=404, detail=f"Versione {number} non trovata")
    return v


@router.get("")
async def list_versions(
    limit: int = Query(50, ge=1, le=500),
    before: Optional[int] = Query(None, ge=1),
    session: AsyncSession = Depends(get_session),
    _: User = Depends(require_permission("firewall.view")),
):
    q = select(ConfigVersion).order_by(ConfigVersion.number.desc()).limit(limit)
    if before is not None:
        q = q.where(ConfigVersion.number < before)
    rows = (await session.execute(q)).scalars().all()
    return {"total": await service.count(session), "items": [_head(v) for v in rows]}


@router.get("/{number}")
async def get_version(
    number: int,
    session: AsyncSession = Depends(get_session),
    _: User = Depends(require_permission("firewall.view")),
):
    v = await _get(session, number)
    return {**_head(v), "state_schema": v.state_schema, "state": v.state}


@router.get("/{number}/diff")
async def diff_version(
    number: int,
    against: Optional[int] = Query(None, ge=1, description="Default: the parent version"),
    session: AsyncSession = Depends(get_session),
    _: User = Depends(require_permission("firewall.view")),
):
    v = await _get(session, number)
    base_number = against if against is not None else v.parent
    base = await _get(session, base_number) if base_number is not None else None
    return {
        "number": v.number,
        "against": base.number if base else None,
        "changes": service.diff(base.state if base else None, v.state),
    }


@router.post("/{number}/restore")
async def restore_version(
    number: int,
    session: AsyncSession = Depends(get_session),
    _: User = Depends(require_permission("firewall.manage")),
):
    """The firewall configuration of version `number` written back and
    loaded, as a new "rollback" version. A return that changes how the
    machine is reached waits for its confirmation like any other change."""
    from core.firewall import commit
    from core.firewall.naming import FirewallError
    from core.firewall.orchestrator import firewall_orchestrator
    v = await _get(session, number)
    if commit._awaiting or await service.pending_versions(session):
        raise HTTPException(status_code=409, detail="Una modifica del firewall attende conferma: confermala o annullala prima")
    try:
        warnings = await service.restore_state(session, v.state)
        await firewall_orchestrator.apply_rules(
            session, version_kind="rollback", message=f"Ripristino della versione {number}")
        await session.commit()
    except (FirewallError, ValueError) as e:
        await session.rollback()
        raise HTTPException(status_code=400, detail=str(e))
    return {"status": "ok", "restored": number, "warnings": warnings}
