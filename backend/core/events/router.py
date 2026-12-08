"""
Events API (MADMIN 2.28.0), beside the audit log under /api/logs.
"""
import csv
import io
import math
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import StreamingResponse

from core.auth.dependencies import require_all_permissions, require_permission
from core.auth.models import User
from core.database import get_session
from core.timeutil import as_utc, utcnow

from . import service
from .models import CATEGORIES, LEVELS, EventLog

router = APIRouter(prefix="/api/logs/events", tags=["Events"])

EXPORT_MAX = 100_000


class EventItem(BaseModel):
    id: str
    timestamp: str
    category: str
    level: str
    kind: str
    module: Optional[str] = None
    object: Optional[str] = None
    message: str
    data: Dict = {}
    actor: Optional[str] = None
    client_ip: Optional[str] = None
    source: str


class EventListResponse(BaseModel):
    items: List[EventItem]
    total: int
    page: int
    pages: int
    per_page: int


class EventFacets(BaseModel):
    modules: List[str]
    kinds: List[str]


class EventSettingsBody(BaseModel):
    retention_days: Dict[str, int]
    syslog_categories: List[str]


class EventSettingsUpdate(BaseModel):
    retention_days: Optional[Dict[str, int]] = None
    syslog_categories: Optional[List[str]] = None


def _date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return as_utc(datetime.fromisoformat(value))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Data non valida: {value}")


def _where(category, level, module, kind, search, actor, from_date, to_date):
    c = []
    if category:
        if category not in CATEGORIES:
            raise HTTPException(status_code=400, detail="Categoria non valida")
        c.append(EventLog.category == category)
    if level:
        if level not in LEVELS:
            raise HTTPException(status_code=400, detail="Livello non valido")
        # a level and the ones above it
        c.append(EventLog.level.in_(LEVELS[LEVELS.index(level):]))
    if module:
        c.append(EventLog.module == module)
    if kind:
        c.append(EventLog.kind == kind)
    if actor:
        c.append(EventLog.actor == actor)
    if search:
        pattern = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        c.append(or_(EventLog.message.ilike(pattern, escape="\\"), EventLog.object.ilike(pattern, escape="\\")))
    f, t = _date(from_date), _date(to_date)
    if f:
        c.append(EventLog.timestamp >= f)
    if t:
        c.append(EventLog.timestamp <= t)
    return and_(*c) if c else True


def _item(e: EventLog) -> dict:
    return {
        "id": str(e.id), "timestamp": e.timestamp.isoformat(), "category": e.category, "level": e.level,
        "kind": e.kind, "module": e.module, "object": e.object, "message": e.message, "data": e.data or {},
        "actor": e.actor, "client_ip": e.client_ip, "source": e.source,
    }


@router.get("", response_model=EventListResponse)
async def list_events(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=10, le=200),
    category: Optional[str] = None,
    level: Optional[str] = None,
    module: Optional[str] = None,
    kind: Optional[str] = None,
    search: Optional[str] = Query(default=None, max_length=200),
    actor: Optional[str] = None,
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(category, level, module, kind, search, actor, from_date, to_date)
    total = (await session.execute(select(func.count(EventLog.id)).where(where))).scalar() or 0
    rows = (await session.execute(
        select(EventLog).where(where).order_by(EventLog.timestamp.desc(), EventLog.id)
        .offset((page - 1) * per_page).limit(per_page))).scalars().all()
    return {"items": [_item(e) for e in rows], "total": total, "page": page,
            "pages": math.ceil(total / per_page) if total else 1, "per_page": per_page}


@router.get("/facets", response_model=EventFacets)
async def event_facets(
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    """Modules and kinds present, for the filters."""
    modules = (await session.execute(
        select(EventLog.module).where(EventLog.module.is_not(None)).distinct())).scalars().all()
    kinds = (await session.execute(select(EventLog.kind).distinct())).scalars().all()
    return {"modules": sorted(m for m in modules if m), "kinds": sorted(kinds)}


def _cell(value) -> str:
    # a cell starting with = + - @ is run as a formula by spreadsheets
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", chr(9), chr(13)) else text


@router.get("/export")
async def export_events(
    category: Optional[str] = None,
    level: Optional[str] = None,
    module: Optional[str] = None,
    kind: Optional[str] = None,
    search: Optional[str] = Query(default=None, max_length=200),
    actor: Optional[str] = None,
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(category, level, module, kind, search, actor, from_date, to_date)
    rows = (await session.execute(
        select(EventLog).where(where).order_by(EventLog.timestamp.desc()).limit(EXPORT_MAX))).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "category", "level", "kind", "module", "object", "actor", "client_ip", "message"])
    for e in rows:
        w.writerow([_cell(v) for v in (e.timestamp.isoformat(), e.category, e.level, e.kind, e.module, e.object,
                                       e.actor, e.client_ip, e.message)])
    name = f"madmin-events-{utcnow():%Y%m%d-%H%M%S}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _settings_body(s) -> dict:
    return {"retention_days": service.retention_of(s),
            "syslog_categories": [c for c in (s.syslog_categories or []) if c in CATEGORIES]}


@router.get("/settings", response_model=EventSettingsBody)
async def get_event_settings(
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    return _settings_body(await service.get_settings(session))


@router.patch("/settings", response_model=EventSettingsBody)
async def update_event_settings(
    body: EventSettingsUpdate,
    current_user: User = Depends(require_all_permissions(["settings.manage", "logs.view"])),
    session: AsyncSession = Depends(get_session),
):
    s = await service.get_settings(session)
    if body.retention_days is not None:
        days = service.retention_of(s)
        for k, v in body.retention_days.items():
            if k not in CATEGORIES:
                raise HTTPException(status_code=400, detail=f"Categoria non valida: {k}")
            if not 1 <= int(v) <= 3650:
                raise HTTPException(status_code=400, detail="Conservazione: da 1 a 3650 giorni")
            days[k] = int(v)
        s.retention_days = days
    if body.syslog_categories is not None:
        bad = [c for c in body.syslog_categories if c not in CATEGORIES]
        if bad:
            raise HTTPException(status_code=400, detail=f"Categoria non valida: {bad[0]}")
        s.syslog_categories = sorted(set(body.syslog_categories), key=CATEGORIES.index)
    s.updated_at = utcnow()
    session.add(s)
    await session.commit()
    await session.refresh(s)
    from core.audit.syslog import syslog_forwarder
    await syslog_forwarder.reload()
    service.user("events.settings_changed", "event settings changed",
                 data={"retention": ",".join(f"{k}={v}" for k, v in service.retention_of(s).items()),
                       "syslog": ",".join(s.syslog_categories or [])})
    return _settings_body(s)
