"""
Blocked packets (MADMIN 2.29.0): packets the firewall dropped or rejected,
logged by the rules that ask for it and by the implicit drops of input and
forward when turned on. madmind reads them from NFLOG; the backend stores
them here (core.blocked.service).

`fw_blocked_log` is partitioned on `ts` (one table per UTC hour since
2.30.0, `fw_blocked_log_YYYYMMDDHH`, made by the ingest; 2.29.0 made one per
day): retention and the size cap drop whole partitions (core.partitions).
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Column, DateTime, Index, PrimaryKeyConstraint
from sqlmodel import Field, SQLModel

from core.timeutil import utcnow

TABLE = "fw_blocked_log"
DEFAULT_RETENTION_DAYS = 7
# Log rules' limit: packets per second for each rule, and the burst
DEFAULT_RATE = 10
DEFAULT_BURST = 20


class BlockedPacket(SQLModel, table=True):
    __tablename__ = TABLE
    __table_args__ = (
        PrimaryKeyConstraint("id", "ts"),
        Index("ix_fw_blocked_log_src", "src"),
        Index("ix_fw_blocked_log_dst", "dst"),
        Index("ix_fw_blocked_log_rule_key", "rule_key"),
        {"postgresql_partition_by": "RANGE (ts)"},
    )

    id: uuid.UUID = Field(default_factory=uuid.uuid4)
    ts: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False, index=True))
    # what logged it: ID_<rule id>, input, forward
    rule_key: str = Field(max_length=64)
    rule_id: Optional[uuid.UUID] = Field(default=None)
    chain: Optional[str] = Field(default=None, max_length=20)     # INPUT, FORWARD, GW_EXCEPTIONS
    action: str = Field(default="DROP", max_length=10)             # DROP | REJECT
    iif: Optional[str] = Field(default=None, max_length=20)
    oif: Optional[str] = Field(default=None, max_length=20)
    family: int = Field(default=4)
    proto: int = Field(default=0)
    src: str = Field(max_length=45)
    dst: str = Field(max_length=45)
    sport: Optional[int] = Field(default=None)
    dport: Optional[int] = Field(default=None)
    tcp_flags: Optional[str] = Field(default=None, max_length=8)
    icmp_type: Optional[int] = Field(default=None)
    icmp_code: Optional[int] = Field(default=None)
    length: int = Field(default=0)


class BlockedSettings(SQLModel, table=True):
    """Singleton (id=1)."""
    __tablename__ = "fw_blocked_settings"

    id: int = Field(default=1, primary_key=True)
    # the implicit drops (MADMIN_INPUT_IMPLICIT_DENY, MADMIN_IMPLICIT_DENY)
    log_input_deny: bool = Field(default=False)
    log_forward_deny: bool = Field(default=False)
    rate: int = Field(default=DEFAULT_RATE)
    burst: int = Field(default=DEFAULT_BURST)
    retention_days: int = Field(default=DEFAULT_RETENTION_DAYS)
    updated_at: datetime = Field(default_factory=utcnow)


class BlockedCursor(SQLModel, table=True):
    """Singleton (id=1): how far madmind's blocked packets were read."""
    __tablename__ = "fw_blocked_cursor"

    id: int = Field(default=1, primary_key=True)
    boot: Optional[str] = Field(default=None, max_length=32)
    seq: int = Field(default=0)
    lost: int = Field(default=0)          # dropped from madmind's ring before read, in total
    kernel_lost: int = Field(default=0)   # last value madmind reported (since its start)
    error: Optional[str] = Field(default=None, max_length=300)
