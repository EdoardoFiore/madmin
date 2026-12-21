"""
2.26.0: the password of an imported profile is stored sealed by madmind
(core.vault), longer than the 255 characters of the old column.
"""
from sqlalchemy import text


async def upgrade(conn):
    await conn.execute(text("ALTER TABLE ovpn_instance ALTER COLUMN auth_password TYPE TEXT"))
