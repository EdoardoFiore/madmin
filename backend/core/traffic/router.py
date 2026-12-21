"""
Traffic log API (MADMIN 2.30.0), under /api/logs/traffic.

Lists are paged without a total (`has_more`); without dates they cover the
last 24 hours (partition pruning).
"""
import csv
import io
import ipaddress
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import StreamingResponse

from core.auth.dependencies import require_all_permissions, require_permission
from core import partitions
from core.auth.models import User
from core.database import get_session
from core.timeutil import as_utc, utcnow

from . import service
from .models import TrafficCursor, TrafficRecord

router = APIRouter(prefix="/api/logs/traffic", tags=["Traffic log"])

EXPORT_MAX = 100_000
PROTOS = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132, "gre": 47, "esp": 50}


class TrafficItem(BaseModel):
    id: str
    end: str
    start: Optional[str] = None
    duration_ms: Optional[int] = None
    rule_id: Optional[str] = None
    rule_label: Optional[str] = None
    proto: int
    src: str
    dst: str
    sport: Optional[int] = None
    dport: Optional[int] = None
    icmp_type: Optional[int] = None
    snat: Optional[str] = None
    snat_port: Optional[int] = None
    dnat: Optional[str] = None
    dnat_port: Optional[int] = None
    packets_out: Optional[int] = None
    bytes_out: Optional[int] = None
    packets_in: Optional[int] = None
    bytes_in: Optional[int] = None
    replied: bool
    offloaded: bool


class TrafficList(BaseModel):
    items: List[TrafficItem]
    page: int
    per_page: int
    has_more: bool


class Top(BaseModel):
    key: str
    sessions: int
    bytes: int


class TrafficStats(BaseModel):
    sessions: int
    bytes: int
    sources: List[Top]
    destinations: List[Top]
    ports: List[Top]


class TrafficSettingsBody(BaseModel):
    retention_days: int
    max_size_gb: float
    used_bytes: int = 0      # traffic + blocked packets logs together
    lost: int = 0
    kernel_lost: int = 0
    accounting: bool = False
    timestamps: bool = False
    error: Optional[str] = None


class TrafficSettingsUpdate(BaseModel):
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)
    max_size_gb: Optional[float] = Field(default=None, ge=service.MIN_SIZE_GB, le=service.MAX_SIZE_GB)


def _date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return as_utc(datetime.fromisoformat(value))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Data non valida: {value}")


def _addr(columns, value: str):
    """An address filter on any of `columns`: one IP, or a /8, /16, /24."""
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return [c == str(net.network_address) for c in columns]
            if net.version == 4 and net.prefixlen % 8 == 0:
                prefix = ".".join(str(net.network_address).split(".")[:net.prefixlen // 8])
                return [c.like(prefix + ".%") for c in columns]
            raise HTTPException(status_code=400, detail="Rete: solo /8, /16, /24 o un singolo IP")
        ip = str(ipaddress.ip_address(value))
        return [c == ip for c in columns]
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Indirizzo non valido: {value}")


def _where(from_date, to_date, rule_id, src, dst, port, proto):
    from sqlalchemy import or_
    t = _date(to_date) or utcnow()
    f = _date(from_date) or (t - timedelta(hours=24))
    c = [TrafficRecord.ts >= f, TrafficRecord.ts <= t]
    if rule_id:
        try:
            c.append(TrafficRecord.rule_id == uuid.UUID(rule_id))
        except ValueError:
            raise HTTPException(status_code=400, detail="Regola non valida")
    if src:
        c.append(or_(*_addr([TrafficRecord.src], src)))
    if dst:
        # the address asked for, before or after destination NAT
        c.append(or_(*_addr([TrafficRecord.dst, TrafficRecord.dnat], dst)))
    if port is not None:
        c.append(or_(TrafficRecord.dport == port, TrafficRecord.dnat_port == port))
    if proto:
        number = PROTOS.get(proto.lower())
        if number is None:
            raise HTTPException(status_code=400, detail="Protocollo non valido")
        c.append(TrafficRecord.proto == number)
    return and_(*c)


async def _labels(session, ids) -> Dict:
    from core.firewall.models import MachineFirewallRule
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    rows = (await session.execute(
        select(MachineFirewallRule.id, MachineFirewallRule.chain, MachineFirewallRule.comment)
        .where(MachineFirewallRule.id.in_(ids)))).all()
    return {r.id: r.comment or r.chain for r in rows}


def _item(r: TrafficRecord, labels: Dict) -> dict:
    return {
        "id": str(r.id), "end": r.ts.isoformat(), "start": r.start.isoformat() if r.start else None,
        "duration_ms": r.duration_ms, "rule_id": str(r.rule_id) if r.rule_id else None,
        "rule_label": labels.get(r.rule_id), "proto": r.proto, "src": r.src, "dst": r.dst, "sport": r.sport,
        "dport": r.dport, "icmp_type": r.icmp_type, "snat": r.snat, "snat_port": r.snat_port, "dnat": r.dnat,
        "dnat_port": r.dnat_port, "packets_out": r.packets_out, "bytes_out": r.bytes_out,
        "packets_in": r.packets_in, "bytes_in": r.bytes_in, "replied": r.replied, "offloaded": r.offloaded,
    }


@router.get("", response_model=TrafficList)
async def list_traffic(
    page: int = Query(default=1, ge=1, le=10_000),
    per_page: int = Query(default=50, ge=10, le=200),
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule_id: Optional[str] = Query(default=None, max_length=40),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(from_date, to_date, rule_id, src, dst, port, proto)
    rows = (await session.execute(
        select(TrafficRecord).where(where).order_by(TrafficRecord.ts.desc(), TrafficRecord.id)
        .offset((page - 1) * per_page).limit(per_page + 1))).scalars().all()
    labels = await _labels(session, [r.rule_id for r in rows])
    return {"items": [_item(r, labels) for r in rows[:per_page]], "page": page, "per_page": per_page,
            "has_more": len(rows) > per_page}


@router.get("/stats", response_model=TrafficStats)
async def traffic_stats(
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule_id: Optional[str] = Query(default=None, max_length=40),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    """Sessions and bytes of the window; the top talkers by bytes."""
    where = _where(from_date, to_date, rule_id, src, dst, port, proto)
    volume = func.coalesce(TrafficRecord.bytes_out, 0) + func.coalesce(TrafficRecord.bytes_in, 0)
    sessions, total = (await session.execute(
        select(func.count(), func.coalesce(func.sum(volume), 0)).select_from(TrafficRecord).where(where))).one()

    async def top(column):
        b = func.coalesce(func.sum(volume), 0).label("b")
        rows = (await session.execute(
            select(column, func.count(), b).where(where, column.is_not(None)).group_by(column)
            .order_by(b.desc()).limit(10))).all()
        return [{"key": str(k), "sessions": n, "bytes": int(v)} for k, n, v in rows]

    return {"sessions": sessions or 0, "bytes": int(total or 0), "sources": await top(TrafficRecord.src),
            "destinations": await top(TrafficRecord.dst), "ports": await top(TrafficRecord.dport)}


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", chr(9), chr(13)) else text


@router.get("/export")
async def export_traffic(
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule_id: Optional[str] = Query(default=None, max_length=40),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(from_date, to_date, rule_id, src, dst, port, proto)
    rows = (await session.execute(
        select(TrafficRecord).where(where).order_by(TrafficRecord.ts.desc()).limit(EXPORT_MAX))).scalars().all()
    labels = await _labels(session, [r.rule_id for r in rows])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["start", "end", "duration_ms", "rule", "proto", "src", "sport", "dst", "dport", "snat", "snat_port",
                "dnat", "dnat_port", "packets_out", "bytes_out", "packets_in", "bytes_in", "replied", "offloaded"])
    for r in rows:
        w.writerow([_cell(v) for v in (
            r.start.isoformat() if r.start else None, r.ts.isoformat(), r.duration_ms, labels.get(r.rule_id),
            r.proto, r.src, r.sport, r.dst, r.dport, r.snat, r.snat_port, r.dnat, r.dnat_port, r.packets_out,
            r.bytes_out, r.packets_in, r.bytes_in, r.replied, r.offloaded)])
    name = f"madmin-traffic-{utcnow():%Y%m%d-%H%M%S}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def _settings_body(session, s) -> dict:
    cur = (await session.execute(select(TrafficCursor).where(TrafficCursor.id == 1))).scalar_one_or_none()
    return {
        "retention_days": s.retention_days, "max_size_gb": service.max_bytes(s) / (1 << 30),
        "used_bytes": await partitions.used(session),
        "lost": cur.lost if cur else 0,
        "kernel_lost": cur.kernel_lost if cur else 0, "accounting": cur.accounting if cur else False,
        "timestamps": cur.timestamps if cur else False, "error": cur.error if cur else None,
    }


@router.get("/settings", response_model=TrafficSettingsBody)
async def get_traffic_settings(
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    s = await service.get_settings(session)
    await session.commit()
    return await _settings_body(session, s)


@router.patch("/settings", response_model=TrafficSettingsBody)
async def update_traffic_settings(
    body: TrafficSettingsUpdate,
    current_user: User = Depends(require_all_permissions(["firewall.manage", "logs.view"])),
    session: AsyncSession = Depends(get_session),
):
    s = await service.get_settings(session)
    if body.retention_days is not None:
        s.retention_days = body.retention_days
    if body.max_size_gb is not None:
        s.max_size_gb = round(body.max_size_gb, 2)
    s.updated_at = utcnow()
    session.add(s)
    await session.commit()
    await session.refresh(s)
    from core.events import service as events
    events.user("firewall.traffic_log_settings", "traffic log settings changed",
                data={"retention": s.retention_days, "max_size_gb": f"{s.max_size_gb:g}"})
    if body.max_size_gb is not None:
        await service.enforce_cap(session)   # a lower cap takes effect now
    return await _settings_body(session, s)
