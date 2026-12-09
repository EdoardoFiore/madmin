"""
2.32.0: nat_lan, the NAT of the tunnel subnet towards the internal networks.
NULL until sync.settle_nat_lan (on_startup) writes what the instance did.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text("ALTER TABLE ovpn_instance ADD COLUMN IF NOT EXISTS nat_lan BOOLEAN"))
