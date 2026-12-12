"""
DNS firewall as typed IR: port 53, UDP and TCP (zone transfers, large
answers), in MOD_DNS_INPUT while bind9 is meant to run
(DnsSettings.service_enabled); it closes when the service is stopped.

With listener interfaces chosen (2.40.0) the port opens only on them: a
query has to come in through one of them. Every interface otherwise, as
named then listens on every address. A stored value that is not a list of
names opens nothing (named listens on 127.0.0.1 only, sync.listen_spec).
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.firewall import ir


def rules_for(listen, interfaces) -> list:
    if listen and not interfaces:
        return []   # 127.0.0.1 only: loopback is always accepted
    rules = []
    for iface in interfaces or [None]:
        where = f" on {iface}" if iface else ""
        rules += [
            ir.rule(action=ir.verdict("ACCEPT"), protocol="udp", port="53", in_interface=iface,
                    comment=f"DNS UDP{where}"),
            ir.rule(action=ir.verdict("ACCEPT"), protocol="tcp", port="53", in_interface=iface,
                    comment=f"DNS TCP{where}"),
        ]
    return rules


async def run(session: AsyncSession) -> dict:
    from modules.dns.models import DnsSettings
    from modules.dns.sync import listen_spec

    settings = (await session.execute(select(DnsSettings).limit(1))).scalar_one_or_none()
    rules = []
    if settings and settings.service_enabled:
        rules = rules_for(*listen_spec(settings.listen_interfaces))
    return {"chains": {"MOD_DNS_INPUT": rules}}
