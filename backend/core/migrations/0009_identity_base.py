"""
2.60.0: where people and groups are looked for in a directory (core.identity).
"""
from sqlalchemy import text


async def upgrade(conn):
    for column in ("user_base", "group_base"):
        await conn.execute(text(
            f"ALTER TABLE IF EXISTS identity_provider ADD COLUMN IF NOT EXISTS {column} VARCHAR(1000)"))
