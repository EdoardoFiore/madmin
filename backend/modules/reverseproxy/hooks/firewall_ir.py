"""
Reverse proxy firewall as typed IR (nftables, MADMIN 2 phase 2): HTTP and
HTTPS open while the module is active, as router._apply_chain_rules does
in MOD_REVPROXY_INPUT.
"""
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir


async def run(session: AsyncSession) -> dict:
    return {"chains": {"MOD_REVPROXY_INPUT": [
        ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="80", comment="madmin-revproxy:80"),
        ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="443", comment="madmin-revproxy:443"),
    ]}}
