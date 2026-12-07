"""Shadow analysis (2.19.0): madmind's findings as GET /rules shows them."""
from types import SimpleNamespace

import pytest

from core.firewall import router

A, B, PF, POL, ADV = "aaaa", "bbbb", "cccc", "dddd", "eeee"


def _row(rid, seq=None, auto=False):
    return SimpleNamespace(id=rid, seq=seq, auto_generated=auto, shadow_kind=None, shadowed_by=None,
                           shadowed_by_seq=None, forward_blocked_by=None, forward_blocked_by_seq=None,
                           nat_overridden_by=None, nat_overridden_by_seq=None)


def _finding(hook, rule, by, kind):
    return {"hook": hook, "rule": {"chain": hook, "index": 1, "comment": rule},
            "by": {"chain": hook, "index": 0, "comment": by}, "kind": kind}


@pytest.fixture
def madmind(monkeypatch):
    found = []

    class Client:
        async def call(self, method, params, timeout=None):
            assert method == "firewall_shadow" and "ruleset" in params
            return {"findings": found}

    async def build_ir(session, orchestrator):
        return {"sets": [], "chains": []}

    import core.madmind.client as client
    from core.firewall import ir
    monkeypatch.setattr(client, "get_client", lambda: Client())
    monkeypatch.setattr(ir, "build_ir", build_ir)
    return found


async def test_rows_annotated(madmind):
    rows = [_row(A, 1), _row(B, 2), _row(PF, 1), _row(f"auto-dnat-{PF}", auto=True), _row(POL, 3),
            _row(f"auto-nat-{POL}", auto=True), _row(ADV, 1), _row("auto-implicit-deny", auto=True)]
    madmind += [
        _finding("input", f"ID_{B}", f"ID_{A}", "redundant"),
        _finding("forward", f"MADMIN_AUTO_DNAT_{PF}", f"ID_{A}", "shadowed"),
        _finding("postrouting", f"MADMIN_AUTO_NAT_{POL}", f"ID_{ADV}", "shadowed"),
        # by an engine rule, or an automatic row made redundant: not shown
        _finding("input", f"ID_{A}", "MADMIN_BUILTIN_LOOPBACK", "shadowed"),
        _finding("forward", "MADMIN_IMPLICIT_DENY", f"ID_{A}", "duplicate"),
    ]
    await router._annotate_shadow(None, rows, full=True)
    by = {r.id: r for r in rows}
    assert (by[B].shadowed_by, by[B].shadowed_by_seq, by[B].shadow_kind) == (A, 1, "redundant")
    assert by[A].shadow_kind is None
    assert by[f"auto-dnat-{PF}"].shadow_kind == "shadowed"
    assert (by[PF].forward_blocked_by, by[PF].forward_blocked_by_seq) == (A, 1)
    assert (by[POL].nat_overridden_by, by[POL].nat_overridden_by_seq) == (ADV, 1)
    assert by[f"auto-nat-{POL}"].shadow_kind is None
    assert by["auto-implicit-deny"].shadow_kind is None


async def test_nat_override_only_in_full_listing(madmind):
    rows = [_row(POL, 3), _row(f"auto-nat-{POL}", auto=True), _row(ADV, 1)]
    madmind.append(_finding("postrouting", f"MADMIN_AUTO_NAT_{POL}", f"ID_{ADV}", "shadowed"))
    await router._annotate_shadow(None, rows, full=False)
    assert rows[0].nat_overridden_by is None


async def test_madmind_unavailable(monkeypatch):
    from core.madmind.client import MadmindUnavailable
    import core.madmind.client as client
    from core.firewall import ir

    class Client:
        async def call(self, *a, **k):
            raise MadmindUnavailable("down")

    async def build_ir(session, orchestrator):
        return {}
    monkeypatch.setattr(client, "get_client", lambda: Client())
    monkeypatch.setattr(ir, "build_ir", build_ir)
    rows = [_row(A, 1)]
    await router._annotate_shadow(None, rows, full=True)
    assert rows[0].shadow_kind is None
