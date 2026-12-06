"""
DNS firewall as typed IR (nftables, MADMIN 2 phase 2): port 53, UDP and TCP
(zone transfers, large answers), in MOD_DNS_INPUT while bind9 is meant to
run (DnsSettings.service_enabled), as service.apply_firewall_rules does
when the service starts. iptables keeps the port open after a stop; here
it closes with the service.
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir


async def run(session: AsyncSession) -> dict:
    from modules.dns.models import DnsSettings

    settings = (await session.execute(select(DnsSettings).limit(1))).scalar_one_or_none()
    rules = []
    if settings and settings.service_enabled:
        rules = [
            ir.rule(action=ir.verdict("ACCEPT"), protocol="udp", port="53", comment="DNS UDP"),
            ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="53", comment="DNS TCP"),
        ]
    return {"chains": {"MOD_DNS_INPUT": rules}}
