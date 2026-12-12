"""
2.40.0: SOA MNAME/RNAME and the name servers of a master zone. NULL keeps
the file a zone had (ns1.<zone> at 127.0.0.1; reverse zones: localhost).
"""
from sqlalchemy import text


async def upgrade(conn):
    for column, kind in (("soa_mname", "VARCHAR(255)"), ("soa_rname", "VARCHAR(255)"),
                         ("nameservers", "VARCHAR(2000)")):
        await conn.execute(text(f"ALTER TABLE dns_zone ADD COLUMN IF NOT EXISTS {column} {kind}"))
