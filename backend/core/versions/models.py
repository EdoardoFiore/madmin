"""Configuration version table."""
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Column, Integer
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel

from core.timeutil import utcnow

KINDS = ("apply", "boot", "restore", "rollback", "import")
STATUSES = ("pending", "confirmed", "rolled_back")


class ConfigVersion(SQLModel, table=True):
    __tablename__ = "config_version"

    number: int = Field(sa_column=Column(Integer, primary_key=True, autoincrement=False))
    created_at: datetime = Field(default_factory=utcnow, index=True)
    author: str = Field(default="system", max_length=100)
    kind: str = Field(default="apply", max_length=16)
    message: Optional[str] = Field(default=None, max_length=500)
    parent: Optional[int] = Field(default=None)
    state_schema: int = Field(default=1)
    state_hash: str = Field(max_length=64, index=True)
    state: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSONB, nullable=False))
    summary: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSONB, nullable=False))
    # Commit-confirm (Phase 2): a version applied in Phase 1 is confirmed at once
    status: str = Field(default="confirmed", max_length=16)
    confirm_mode: Optional[str] = Field(default=None, max_length=16)
    confirm_deadline: Optional[datetime] = Field(default=None)
    confirmed_at: Optional[datetime] = Field(default=None)
