"""
Reverse proxy firewall as typed IR: HTTP and HTTPS open in
MOD_REVPROXY_INPUT while the module is active.
"""
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir


async def run(session: AsyncSession) -> dict:
    return {"chains": {"MOD_REVPROXY_INPUT": [
        ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="80", comment="madmin-revproxy:80"),
        ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="443", comment="madmin-revproxy:443"),
    ]}}
