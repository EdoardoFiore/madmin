"""
Blocked packets API (MADMIN 2.29.0), under /api/logs/blocked.

The table can be large: lists are paged without a total (`has_more`), and
without dates they cover the last 24 hours (partition pruning).
"""
import csv
import io
import ipaddress
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import StreamingResponse

from core.auth.dependencies import require_all_permissions, require_permission
from core.auth.models import User
from core.database import get_session
from core.timeutil import as_utc, utcnow

from . import service
from .models import BlockedCursor, BlockedPacket

router = APIRouter(prefix="/api/logs/blocked", tags=["Blocked packets"])

EXPORT_MAX = 100_000
PROTOS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "sctp": 132, "gre": 47, "esp": 50}


class BlockedItem(BaseModel):
    id: str
    timestamp: str
    rule_key: str
    rule_id: Optional[str] = None
    rule_label: Optional[str] = None
    chain: Optional[str] = None
    action: str
    iif: Optional[str] = None
    oif: Optional[str] = None
    family: int
    proto: int
    src: str
    dst: str
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: Optional[str] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    length: int


class BlockedList(BaseModel):
    items: List[BlockedItem]
    page: int
    per_page: int
    has_more: bool


class Count(BaseModel):
    key: str
    count: int


class BlockedStats(BaseModel):
    total: int
    sources: List[Count]
    ports: List[Count]
    rules: List[Count]


class BlockedSettingsBody(BaseModel):
    log_input_deny: bool
    log_forward_deny: bool
    rate: int
    burst: int
    retention_days: int
    # madmind's reader: lost packets, why it cannot read (if it cannot)
    lost: int = 0
    kernel_lost: int = 0
    error: Optional[str] = None


class BlockedSettingsUpdate(BaseModel):
    log_input_deny: Optional[bool] = None
    log_forward_deny: Optional[bool] = None
    rate: Optional[int] = Field(default=None, ge=1, le=10_000)
    burst: Optional[int] = Field(default=None, ge=1, le=100_000)
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)


def _date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return as_utc(datetime.fromisoformat(value))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Data non valida: {value}")


def _addr(column, value: str):
    """An address filter: one IP, or every address of a network."""
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return column == str(net.network_address)
            if net.version == 4 and net.prefixlen % 8 == 0:
                prefix = ".".join(str(net.network_address).split(".")[:net.prefixlen // 8])
                return column.like(prefix + ".%")
            raise HTTPException(status_code=400, detail="Rete: solo /8, /16, /24 o un singolo IP")
        return column == str(ipaddress.ip_address(value))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Indirizzo non valido: {value}")


def _where(from_date, to_date, rule, src, dst, port, proto, iif, chain):
    t = _date(to_date) or utcnow()
    f = _date(from_date) or (t - timedelta(hours=24))
    c = [BlockedPacket.ts >= f, BlockedPacket.ts <= t]
    if rule:
        c.append(BlockedPacket.rule_key == rule)
    if src:
        c.append(_addr(BlockedPacket.src, src))
    if dst:
        c.append(_addr(BlockedPacket.dst, dst))
    if port is not None:
        c.append(BlockedPacket.dport == port)
    if proto:
        number = PROTOS.get(proto.lower())
        if number is None:
            raise HTTPException(status_code=400, detail="Protocollo non valido")
        c.append(BlockedPacket.proto == number)
    if iif:
        c.append(BlockedPacket.iif == iif)
    if chain:
        c.append(BlockedPacket.chain == chain.upper())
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


def _item(p: BlockedPacket, labels: Dict) -> dict:
    return {
        "id": str(p.id), "timestamp": p.ts.isoformat(), "rule_key": p.rule_key,
        "rule_id": str(p.rule_id) if p.rule_id else None, "rule_label": labels.get(p.rule_id),
        "chain": p.chain, "action": p.action, "iif": p.iif, "oif": p.oif, "family": p.family, "proto": p.proto,
        "src": p.src, "dst": p.dst, "sport": p.sport, "dport": p.dport, "tcp_flags": p.tcp_flags,
        "icmp_type": p.icmp_type, "icmp_code": p.icmp_code, "length": p.length,
    }


@router.get("", response_model=BlockedList)
async def list_blocked(
    page: int = Query(default=1, ge=1, le=10_000),
    per_page: int = Query(default=50, ge=10, le=200),
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule: Optional[str] = Query(default=None, max_length=64),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    iif: Optional[str] = Query(default=None, max_length=20),
    chain: Optional[str] = Query(default=None, max_length=20),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(from_date, to_date, rule, src, dst, port, proto, iif, chain)
    rows = (await session.execute(
        select(BlockedPacket).where(where).order_by(BlockedPacket.ts.desc(), BlockedPacket.id)
        .offset((page - 1) * per_page).limit(per_page + 1))).scalars().all()
    labels = await _labels(session, [r.rule_id for r in rows])
    return {"items": [_item(p, labels) for p in rows[:per_page]], "page": page, "per_page": per_page,
            "has_more": len(rows) > per_page}


@router.get("/stats", response_model=BlockedStats)
async def blocked_stats(
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule: Optional[str] = Query(default=None, max_length=64),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    iif: Optional[str] = Query(default=None, max_length=20),
    chain: Optional[str] = Query(default=None, max_length=20),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    """Totals of the window: most blocked sources, ports and rules."""
    where = _where(from_date, to_date, rule, src, dst, port, proto, iif, chain)
    total = (await session.execute(select(func.count()).select_from(BlockedPacket).where(where))).scalar() or 0

    async def top(column):
        n = func.count().label("n")
        rows = (await session.execute(
            select(column, n).where(where, column.is_not(None)).group_by(column).order_by(n.desc()).limit(10)
        )).all()
        return [{"key": str(k), "count": c} for k, c in rows]

    return {"total": total, "sources": await top(BlockedPacket.src), "ports": await top(BlockedPacket.dport),
            "rules": await top(BlockedPacket.rule_key)}


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", chr(9), chr(13)) else text


@router.get("/export")
async def export_blocked(
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    rule: Optional[str] = Query(default=None, max_length=64),
    src: Optional[str] = Query(default=None, max_length=50),
    dst: Optional[str] = Query(default=None, max_length=50),
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    proto: Optional[str] = Query(default=None, max_length=10),
    iif: Optional[str] = Query(default=None, max_length=20),
    chain: Optional[str] = Query(default=None, max_length=20),
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    where = _where(from_date, to_date, rule, src, dst, port, proto, iif, chain)
    rows = (await session.execute(
        select(BlockedPacket).where(where).order_by(BlockedPacket.ts.desc()).limit(EXPORT_MAX))).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "rule", "chain", "action", "iif", "oif", "proto", "src", "sport", "dst", "dport",
                "tcp_flags", "icmp_type", "icmp_code", "length"])
    for p in rows:
        w.writerow([_cell(v) for v in (p.ts.isoformat(), p.rule_key, p.chain, p.action, p.iif, p.oif, p.proto,
                                       p.src, p.sport, p.dst, p.dport, p.tcp_flags, p.icmp_type, p.icmp_code,
                                       p.length)])
    name = f"madmin-blocked-{utcnow():%Y%m%d-%H%M%S}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def _settings_body(session, s) -> dict:
    cur = (await session.execute(select(BlockedCursor).where(BlockedCursor.id == 1))).scalar_one_or_none()
    return {
        "log_input_deny": s.log_input_deny, "log_forward_deny": s.log_forward_deny, "rate": s.rate,
        "burst": s.burst, "retention_days": s.retention_days, "lost": cur.lost if cur else 0,
        "kernel_lost": cur.kernel_lost if cur else 0, "error": cur.error if cur else None,
    }


@router.get("/settings", response_model=BlockedSettingsBody)
async def get_blocked_settings(
    current_user: User = Depends(require_permission("logs.view")),
    session: AsyncSession = Depends(get_session),
):
    s = await service.get_settings(session)
    await session.commit()
    return await _settings_body(session, s)


@router.patch("/settings", response_model=BlockedSettingsBody)
async def update_blocked_settings(
    body: BlockedSettingsUpdate,
    current_user: User = Depends(require_all_permissions(["firewall.manage", "logs.view"])),
    session: AsyncSession = Depends(get_session),
):
    from core.firewall.naming import FirewallError
    from core.firewall.orchestrator import firewall_orchestrator

    s = await service.get_settings(session)
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    rules_changed = any(getattr(s, k) != v for k, v in changes.items() if k != "retention_days")
    for k, v in changes.items():
        setattr(s, k, v)
    s.updated_at = utcnow()
    session.add(s)
    await session.flush()
    try:
        if rules_changed:
            await firewall_orchestrator.apply_rules(session)
        await session.commit()
    except FirewallError as e:
        await session.rollback()
        raise HTTPException(status_code=400, detail=str(e))
    await session.refresh(s)
    from core.events import service as events
    events.user("firewall.blocked_log_settings", "blocked packets log settings changed",
                data={"input": s.log_input_deny, "forward": s.log_forward_deny, "rate": s.rate,
                      "burst": s.burst, "retention": s.retention_days})
    return await _settings_body(session, s)
