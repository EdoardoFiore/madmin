"""
Time in MADMIN is aware UTC: every timestamp produced by the backend, stored
in the database (timestamptz) and sent to the browser carries its offset.

Naive datetimes came from 1.x (datetime.utcnow(), `timestamp without time
zone`): as_utc() reads them as the UTC they always were.
"""
from datetime import datetime, timezone
from typing import Optional

UTC = timezone.utc


def utcnow() -> datetime:
    """The current time, aware, in UTC."""
    return datetime.now(UTC)


def as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """An aware UTC datetime; a naive one is taken as UTC (1.x convention)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
