"""
Traffic log (2.30.0): `machine_firewall_rule.log_traffic` (off) and
`traffic_id` (given at the first apply that logs the rule),
`log_traffic_until` (the log turns itself off then).
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text(
        "ALTER TABLE machine_firewall_rule ADD COLUMN IF NOT EXISTS log_traffic BOOLEAN NOT NULL DEFAULT false"
    ))
    await conn.execute(text("ALTER TABLE machine_firewall_rule ADD COLUMN IF NOT EXISTS traffic_id INTEGER"))
    await conn.execute(text(
        "ALTER TABLE machine_firewall_rule ADD COLUMN IF NOT EXISTS log_traffic_until TIMESTAMP WITH TIME ZONE"
    ))
