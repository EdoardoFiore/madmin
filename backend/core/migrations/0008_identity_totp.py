"""
2.59.0: the one-time codes of people (core.identity.totp).
"""
from sqlalchemy import text


async def upgrade(conn):
    for column in ("totp_secret VARCHAR(255)", "totp_confirmed BOOLEAN NOT NULL DEFAULT FALSE",
                   "totp_last_step INTEGER"):
        await conn.execute(text(f"ALTER TABLE IF EXISTS identity_account ADD COLUMN IF NOT EXISTS {column}"))
