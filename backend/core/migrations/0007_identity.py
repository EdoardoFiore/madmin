"""
2.57.0: panel users from the directory (core.identity). The tables of the
providers and accounts are new (create_all); the user gets the link to its
account.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text('ALTER TABLE "user" ADD COLUMN IF NOT EXISTS identity_account_id UUID'))
    await conn.execute(text(
        'CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_account_id ON "user" (identity_account_id)'))
