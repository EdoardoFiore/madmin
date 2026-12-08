"""
2.27.0: the PKI of server instances is in the database (made by madmind,
keys sealed) instead of easy-rsa files. The rows are filled from the old
files at startup and after a restore (pki.migrate_from_files).
"""
from sqlalchemy import text

_COLUMNS = (
    ("ovpn_instance", "ca_cert", "TEXT"),
    ("ovpn_instance", "ca_key", "TEXT"),
    ("ovpn_instance", "server_cert", "TEXT"),
    ("ovpn_instance", "server_key", "TEXT"),
    ("ovpn_instance", "server_serial", "VARCHAR(64)"),
    ("ovpn_instance", "tls_server_key", "TEXT"),
    ("ovpn_instance", "crl", "TEXT"),
    ("ovpn_instance", "crl_next_update", "TIMESTAMPTZ"),
    ("ovpn_instance", "crl_number", "INTEGER NOT NULL DEFAULT 0"),
    ("ovpn_instance", "revoked_serials", "JSON"),
    ("ovpn_client", "cert", "TEXT"),
    ("ovpn_client", "key", "TEXT"),
    ("ovpn_client", "cert_serial", "VARCHAR(64)"),
)


async def upgrade(conn):
    for table, column, sql_type in _COLUMNS:
        await conn.execute(text(f'ALTER TABLE {table} ADD COLUMN IF NOT EXISTS "{column}" {sql_type}'))
