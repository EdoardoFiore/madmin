"""
The chains MADMIN manages (2.7.0) and the INPUT built-ins.

Managed: filter INPUT (the reachability of the machine itself: UI, SSH, ping,
anything the admin publishes on it), filter FORWARD (policies), nat PREROUTING
(port forwards) and nat POSTROUTING (outbound NAT). filter OUTPUT, nat OUTPUT,
mangle and raw are retired: free rules there were rarely needed (mangle only
allowed ACCEPT/RETURN, a no-op), and they do not move to nftables.

MADMIN_INPUT is built as:
    ESTABLISHED,RELATED accept   (engine)
    -i lo accept                 (engine, hidden: the app itself talks over
                                  localhost: nginx -> uvicorn, PostgreSQL,
                                  resolver, bind, OpenVPN management)
    REDIRECT / DNAT-to-self companions
    the admin's INPUT rules
    implicit DROP                (engine)
so no rule can cut the application off from itself. Cutting the admin off is
still possible (commit-confirm covers it from phase 2).

normalize() brings a configuration from before 2.7.0 (schema step 0003, or
a backup archive) to this model with the same behaviour.
"""
import logging
from typing import List

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

MANAGED_CHAINS = {
    "filter": ("INPUT", "FORWARD", "GW_EXCEPTIONS"),
    "nat": ("PREROUTING", "POSTROUTING"),
}
LOOPBACK_COMMENT = "MADMIN_BUILTIN_LOOPBACK"
INPUT_DENY_COMMENT = "MADMIN_INPUT_IMPLICIT_DENY"
OPEN_INPUT_COMMENT = "INPUT aperto prima della 2.7.0 (nessun DROP finale)"

# Fields that narrow what a rule matches (besides object references)
_MATCH_FIELDS = ("protocol", "source", "destination", "port", "in_interface", "out_interface",
                 "state", "limit_rate", "limit_burst")


def is_managed(table: str, chain: str) -> bool:
    return chain in MANAGED_CHAINS.get(table, ())


def _matches_all(rule, with_refs: set) -> bool:
    return rule.id not in with_refs and not any(getattr(rule, f, None) for f in _MATCH_FIELDS)


def _is_loopback_accept(rule, with_refs: set) -> bool:
    if rule.action != "ACCEPT" or rule.in_interface != "lo" or rule.id in with_refs:
        return False
    return not any(getattr(rule, f, None) for f in _MATCH_FIELDS if f != "in_interface")


async def _drop_rule(session: AsyncSession, rule) -> None:
    from core.firewall.models import FirewallRuleAddress, RuleCounter
    await session.execute(delete(FirewallRuleAddress).where(FirewallRuleAddress.rule_id == rule.id))
    await session.execute(delete(RuleCounter).where(RuleCounter.rule_id == rule.id))
    await session.delete(rule)


def before_surface(version: str) -> bool:
    """A configuration from before 2.7.0 (an unknown version is older)."""
    try:
        return tuple(int(x) for x in str(version).split("+")[0].split(".")[:3]) < (2, 7, 0)
    except ValueError:
        return True


async def normalize(session: AsyncSession, legacy_input: bool = True) -> List[str]:
    """Returns warnings (Italian, for the operator). legacy_input: the INPUT
    chain comes from before 2.7.0 (its end was a DB rule, or nothing)."""
    from core.firewall.models import FirewallRuleAddress, MachineFirewallRule
    from core.firewall.orchestrator import RULE_ORDER

    warnings: List[str] = []
    rules = (await session.execute(select(MachineFirewallRule))).scalars().all()

    # 1. Rules in retired chains: disabled, kept for reference
    retired = [r for r in rules if not is_managed(r.table_name, r.chain) and r.enabled]
    for r in retired:
        r.enabled = False
        session.add(r)
    if retired:
        names = sorted({f"{r.table_name}/{r.chain}" for r in retired})
        warnings.append(
            f"{len(retired)} regole in catene non più gestite ({', '.join(names)}) sono state "
            f"disattivate: MADMIN gestisce solo filter INPUT/FORWARD e nat PREROUTING/POSTROUTING."
        )

    if not legacy_input:
        await session.flush()
        return warnings

    # 2. INPUT: the loopback accept and the final DROP are the engine's now
    with_refs = set((await session.execute(select(FirewallRuleAddress.rule_id))).scalars().all())
    res = await session.execute(
        select(MachineFirewallRule)
        .where(MachineFirewallRule.table_name == "filter", MachineFirewallRule.chain == "INPUT")
        .order_by(*RULE_ORDER)
    )
    input_rules = list(res.scalars().all())

    for r in [r for r in input_rules if _is_loopback_accept(r, with_refs)]:
        await _drop_rule(session, r)
        input_rules.remove(r)

    # The first enabled rule that matches everything decides what the end of
    # the chain did: DROP = the implicit deny (removed), ACCEPT/REJECT = kept
    # as is (it still decides before the implicit deny). None = INPUT was open
    # (the parent chain's ACCEPT policy): an explicit accept keeps it open.
    terminal = next(
        (r for r in input_rules
         if r.enabled and r.action in ("ACCEPT", "DROP", "REJECT") and _matches_all(r, with_refs)),
        None,
    )
    if terminal is not None and terminal.action == "DROP":
        await _drop_rule(session, terminal)
        input_rules.remove(terminal)
    elif terminal is None:
        keep_open = MachineFirewallRule(
            table_name="filter", chain="INPUT", action="ACCEPT",
            comment=OPEN_INPUT_COMMENT, enabled=True, order=len(input_rules),
        )
        session.add(keep_open)
        input_rules.append(keep_open)
        warnings.append(
            "La catena INPUT non terminava con un DROP: aggiunta in fondo una regola ACCEPT generica "
            "per mantenere lo stesso comportamento (ora la fine di INPUT è un DROP implicito). "
            "Rimuovila per limitare l'accesso alla macchina."
        )

    for i, r in enumerate(input_rules):
        r.order = i
        session.add(r)
    await session.flush()
    return warnings
