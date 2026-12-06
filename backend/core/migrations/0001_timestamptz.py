"""
Every `timestamp without time zone` column becomes `timestamptz`.

1.x stored naive UTC (datetime.utcnow()); sqlmodel >= 0.0.45 maps datetime
fields to an aware type that refuses naive values. The stored values are
read as UTC, so no instant changes. Module tables are in the same schema and
are converted too: their models declare the same aware type.
"""
from sqlalchemy import text


async def upgrade(conn):
    rows = (await conn.execute(text(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = 'public' AND data_type = 'timestamp without time zone' "
        "ORDER BY table_name, column_name"
    ))).all()
    for table, column in rows:
        t = '"' + table.replace('"', '""') + '"'
        c = '"' + column.replace('"', '""') + '"'
        await conn.execute(text(
            f"ALTER TABLE {t} ALTER COLUMN {c} TYPE timestamptz USING {c} AT TIME ZONE 'UTC'"
        ))
