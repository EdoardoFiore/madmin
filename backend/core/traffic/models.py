"""
Traffic log (MADMIN 2.30.0): one row per connection a logging rule let in,
written when the connection ends (conntrack DESTROY, read by madmind).
`fw_traffic_log` is partitioned by hour on `ts` (the end), like
`fw_blocked_log` (core.partitions).
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, Column, DateTime, Index, PrimaryKeyConstraint
from sqlmodel import Field, SQLModel

from core.timeutil import utcnow

TABLE = "fw_traffic_log"
DEFAULT_RETENTION_DAYS = 7
DEFAULT_MAX_SIZE_GB = 3.0   # traffic + blocked packets together


class TrafficRecord(SQLModel, table=True):
    __tablename__ = TABLE
    __table_args__ = (
        PrimaryKeyConstraint("id", "ts"),
        Index("ix_fw_traffic_log_src", "src"),
        Index("ix_fw_traffic_log_dst", "dst"),
        Index("ix_fw_traffic_log_rule_id", "rule_id"),
        {"postgresql_partition_by": "RANGE (ts)"},
    )

    id: uuid.UUID = Field(default_factory=uuid.uuid4)
    ts: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False, index=True))   # end
    start: Optional[datetime] = Field(default=None, sa_column=Column(DateTime(timezone=True), nullable=True))
    duration_ms: Optional[int] = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    traffic_id: int = Field(default=0)
    rule_id: Optional[uuid.UUID] = Field(default=None)
    proto: int = Field(default=0)
    src: str = Field(max_length=45)
    dst: str = Field(max_length=45)
    sport: Optional[int] = Field(default=None)
    dport: Optional[int] = Field(default=None)
    icmp_type: Optional[int] = Field(default=None)
    snat: Optional[str] = Field(default=None, max_length=45)
    snat_port: Optional[int] = Field(default=None)
    dnat: Optional[str] = Field(default=None, max_length=45)
    dnat_port: Optional[int] = Field(default=None)
    packets_out: Optional[int] = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    bytes_out: Optional[int] = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    packets_in: Optional[int] = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    bytes_in: Optional[int] = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    replied: bool = Field(default=False)
    offloaded: bool = Field(default=False)


class TrafficSettings(SQLModel, table=True):
    """Singleton (id=1)."""
    __tablename__ = "fw_traffic_settings"

    id: int = Field(default=1, primary_key=True)
    retention_days: int = Field(default=DEFAULT_RETENTION_DAYS)
    # size cap of the traffic and blocked packets logs together (oldest hours
    # dropped first; core.partitions.enforce_cap)
    max_size_gb: float = Field(default=DEFAULT_MAX_SIZE_GB)
    # the last traffic id given: ids go forward, so a connection of a deleted
    # rule ending later is not counted for the next new rule
    last_traffic_id: int = Field(default=0)
    updated_at: datetime = Field(default_factory=utcnow)


class TrafficCursor(SQLModel, table=True):
    """Singleton (id=1): how far madmind's traffic records were read."""
    __tablename__ = "fw_traffic_cursor"

    id: int = Field(default=1, primary_key=True)
    boot: Optional[str] = Field(default=None, max_length=32)
    seq: int = Field(default=0)
    lost: int = Field(default=0)
    kernel_lost: int = Field(default=0)
    accounting: bool = Field(default=False)
    timestamps: bool = Field(default=False)
    error: Optional[str] = Field(default=None, max_length=300)
