"""Reconcile trigger (core/firewall/triggers.py): a commit that wrote a
module table or module_chain asks for the ruleset to be rebuilt."""
from types import SimpleNamespace

from core.firewall import nft_engine, triggers
from core.firewall.models import MachineFirewallRule, ModuleChain
from core.modules.models import InstalledModule


def module_class():
    return type("WgClient", (), {"__module__": "modules.wireguard.models"})


def session(new=(), dirty=(), deleted=()):
    return SimpleNamespace(info={}, new=list(new), dirty=list(dirty), deleted=list(deleted))


def test_relevant_classes():
    assert triggers.relevant_class(module_class())
    assert triggers.relevant_class(ModuleChain)
    assert triggers.relevant_class(InstalledModule)
    # core firewall rows go through apply_rules, not the trigger
    assert not triggers.relevant_class(MachineFirewallRule)


def test_commit_after_module_write_requests_reconcile(monkeypatch):
    calls = []
    monkeypatch.setattr(nft_engine, "request_reconcile", lambda: calls.append(1))
    s = session(dirty=[module_class()()])
    triggers._after_flush(s, None)
    triggers._after_commit(s)
    assert calls == [1]
    # the flag is consumed: the next commit without writes does nothing
    triggers._after_commit(s)
    assert calls == [1]


def test_commit_without_module_write_does_nothing(monkeypatch):
    calls = []
    monkeypatch.setattr(nft_engine, "request_reconcile", lambda: calls.append(1))
    s = session(new=[MachineFirewallRule()])
    triggers._after_flush(s, None)
    triggers._after_commit(s)
    assert calls == []


def test_bulk_statement_marks_session():
    s = session()
    state = SimpleNamespace(is_insert=False, is_update=False, is_delete=True, session=s,
                            all_mappers=[SimpleNamespace(class_=ModuleChain)])
    triggers._do_orm_execute(state)
    assert s.info.get(triggers._DIRTY)
    select_state = SimpleNamespace(is_insert=False, is_update=False, is_delete=False, session=session(),
                                   all_mappers=[SimpleNamespace(class_=ModuleChain)])
    triggers._do_orm_execute(select_state)
    assert not select_state.session.info
