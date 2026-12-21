"""
When the ruleset has to be built again without an explicit apply_rules.

The modules' firewall is derived from their own tables (hooks/firewall_ir.py)
and from the module_chain rows, so a module never calls the firewall: a
committed transaction that wrote one of those tables asks nft_engine for a
reconcile (debounced; loaded only when the IR changed; a flag left by a
rolled back transaction costs one reconcile that finds nothing to load).
Core firewall changes
keep going through apply_rules, which loads at once and reports errors.
"""
from sqlalchemy import event
from sqlalchemy.orm import ORMExecuteState, Session

_DIRTY = "madmin_firewall_dirty"
_CORE_CLASSES = {"ModuleChain", "InstalledModule"}
_installed = False


def relevant_class(cls) -> bool:
    """A table the ruleset is built from, besides the core firewall's own."""
    return cls.__module__.startswith("modules.") or cls.__name__ in _CORE_CLASSES


def _after_flush(session: Session, _ctx) -> None:
    if session.info.get(_DIRTY):
        return
    for obj in (*session.new, *session.dirty, *session.deleted):
        if relevant_class(type(obj)):
            session.info[_DIRTY] = True
            return


def _do_orm_execute(state: ORMExecuteState) -> None:
    # Bulk insert/update/delete statements skip the unit of work
    if not (state.is_insert or state.is_update or state.is_delete):
        return
    if any(relevant_class(m.class_) for m in state.all_mappers):
        state.session.info[_DIRTY] = True


def _after_commit(session: Session) -> None:
    if session.info.pop(_DIRTY, False):
        from . import nft_engine
        nft_engine.request_reconcile()


def install() -> None:
    """Once, at startup (applies to every session, async ones included)."""
    global _installed
    if _installed:
        return
    event.listen(Session, "after_flush", _after_flush)
    event.listen(Session, "do_orm_execute", _do_orm_execute)
    event.listen(Session, "after_commit", _after_commit)
    _installed = True
