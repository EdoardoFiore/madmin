"""
2.58.0: clients and group memberships that follow the access profiles of the
core (access.py).
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text("ALTER TABLE ovpn_client ADD COLUMN IF NOT EXISTS managed BOOLEAN NOT NULL DEFAULT FALSE"))
    await conn.execute(text("ALTER TABLE ovpn_client ADD COLUMN IF NOT EXISTS suspended BOOLEAN NOT NULL DEFAULT FALSE"))
    await conn.execute(text(
        "ALTER TABLE ovpn_group_member ADD COLUMN IF NOT EXISTS managed BOOLEAN NOT NULL DEFAULT FALSE"))
