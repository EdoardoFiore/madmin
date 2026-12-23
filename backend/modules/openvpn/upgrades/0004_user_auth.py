"""
2.57.0: auth_mode of a server (certificate, or certificate and password) and
the account a client belongs to.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text(
        "ALTER TABLE ovpn_instance ADD COLUMN IF NOT EXISTS auth_mode VARCHAR(20) NOT NULL DEFAULT 'cert'"))
    await conn.execute(text("ALTER TABLE ovpn_client ADD COLUMN IF NOT EXISTS account_id UUID"))
    await conn.execute(text("CREATE INDEX IF NOT EXISTS ix_ovpn_client_account_id ON ovpn_client (account_id)"))
