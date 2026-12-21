"""
Events (MADMIN 2.28.0): what happened, by category, beside the audit log of
API calls. Written by the backend (users, system) and read from madmind
(firewall, network, module services). See core.events.service.
"""
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from sqlalchemy import JSON, Column, Index, Text
from sqlmodel import Field, SQLModel

from core.timeutil import utcnow

CATEGORIES = ("user", "system", "module")
LEVELS = ("info", "warning", "error")
# Days kept by default: user actions longest, module chatter (leases, peers) shortest
DEFAULT_RETENTION = {"user": 365, "system": 180, "module": 30}


class EventLog(SQLModel, table=True):
    __tablename__ = "event_log"
    __table_args__ = (Index("ix_event_log_category_timestamp", "category", "timestamp"),)

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    timestamp: datetime = Field(default_factory=utcnow, index=True)
    category: str = Field(max_length=10)                 # user | system | module
    level: str = Field(max_length=10, default="info")    # info | warning | error
    kind: str = Field(max_length=64, index=True)         # dotted: auth.login_failed, openvpn.client_connected
    module: Optional[str] = Field(default=None, max_length=40)
    object: Optional[str] = Field(default=None, max_length=200)
    message: str = Field(sa_column=Column(Text, nullable=False))
    data: Dict = Field(default={}, sa_column=Column(JSON))
    actor: Optional[str] = Field(default=None, max_length=100)
    client_ip: Optional[str] = Field(default=None, max_length=45)
    source: str = Field(default="madmin", max_length=10)  # madmin | madmind


class EventSettings(SQLModel, table=True):
    """Singleton (id=1): retention per category, categories sent to syslog."""
    __tablename__ = "event_settings"

    id: int = Field(default=1, primary_key=True)
    retention_days: Dict = Field(default=dict(DEFAULT_RETENTION), sa_column=Column(JSON))
    syslog_categories: List[str] = Field(default=list(CATEGORIES), sa_column=Column(JSON))
    updated_at: datetime = Field(default_factory=utcnow)


class EventCursor(SQLModel, table=True):
    """Singleton (id=1): how far madmind's events were read (its start and seq)."""
    __tablename__ = "event_cursor"

    id: int = Field(default=1, primary_key=True)
    boot: Optional[str] = Field(default=None, max_length=32)
    seq: int = Field(default=0)
    lost: int = Field(default=0)   # events madmind dropped before they were read, in total
