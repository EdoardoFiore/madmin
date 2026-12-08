"""
Blocked packets log (2.29.0): `machine_firewall_rule.log_blocked`, false for
every existing rule (nothing is logged until asked).
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text(
        "ALTER TABLE machine_firewall_rule ADD COLUMN IF NOT EXISTS log_blocked BOOLEAN NOT NULL DEFAULT false"
    ))
