"""
WAN edit protection (security audit run-1, lead 16): the locked WAN interface
is now stored, not derived from the live default route each request. A
network.manage user could move the default route to a LAN (static gateway) and
the real WAN would stop being locked.

For an install that already has protection enabled with no stored name, capture
the current default-route interface now, while the route is still correct.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text(
        "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS wan_protection_interface VARCHAR"
    ))
    row = (await conn.execute(text(
        "SELECT wan_protection_enabled, wan_protection_interface FROM system_settings WHERE id = 1"
    ))).first()
    if row and row[0] and not row[1]:
        try:
            from core.network.utils import get_default_interface
            wan = get_default_interface()
        except Exception:
            wan = None
        if wan:
            await conn.execute(
                text("UPDATE system_settings SET wan_protection_interface = :w WHERE id = 1"),
                {"w": wan},
            )
