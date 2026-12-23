"""
2.59.0: a server can ask for a one-time code besides the password.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text(
        "ALTER TABLE ovpn_instance ADD COLUMN IF NOT EXISTS require_totp BOOLEAN NOT NULL DEFAULT FALSE"))
