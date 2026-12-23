"""/api/health says `warmup` until MADMIN and madmind have both been up for 5 minutes."""
import asyncio

import pytest

from core.madmind.client import MadmindUnavailable
from core.system import warmup


@pytest.fixture
def machine(monkeypatch):
    class Machine:
        now = 1000.0
        madmind = 1000.0  # when it started; None = not answering
        asked = 0

        async def call(self, method, params=None, timeout=None):
            self.asked += 1
            if self.madmind is None:
                raise MadmindUnavailable("down")
            return {"uptime_s": int(self.now - self.madmind)}

        def left(self, now):
            self.now = now
            return asyncio.run(warmup.warmup_remaining())

    m = Machine()
    monkeypatch.setattr(warmup.time, "monotonic", lambda: m.now)
    monkeypatch.setattr(warmup, "get_client", lambda: m)
    monkeypatch.setattr(warmup, "_started", 1000.0)
    monkeypatch.setattr(warmup, "_madmind_started", None)
    monkeypatch.setattr(warmup, "_asked", None)
    return m


def test_five_minutes(machine):
    assert machine.left(1000) == 300
    assert machine.left(1299) == 1
    assert machine.left(1300) == 0
    assert machine.left(9000) == 0


def test_madmind_restarted_alone(machine):
    assert machine.left(5000) == 0
    machine.madmind = 5010
    assert machine.left(5020) == 290
    assert machine.left(5310) == 0


def test_madmind_not_answering(machine):
    machine.madmind = None
    assert machine.left(1100) == 200
    assert machine.left(1300) == 0


def test_madmind_asked_seldom(machine):
    for s in range(10):
        machine.left(1000 + s)
    assert machine.asked == 2
