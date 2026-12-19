"""Regressions for the security audit run-1 backend findings (2.55.x):

- Lead 10: a plain archive is refused when encryption is configured / named .enc.
- Lead 12: reverse-proxy forward-target guard catches IPv4-mapped IPv6.
- Lead 16: WAN lock uses the stored interface name, not the live default route.
- Lead 20: 422 validation errors are stripped of the echoed input in the audit log.
- Lead 23: the public VPN download handlers never block the event loop.
"""
import asyncio
import gzip
import io
import json
import os
import tarfile
import time
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException


# ----------------------------------------------------------------- lead 20

def test_audit_validation_detail_drops_input():
    from core.audit.middleware import _safe_validation_detail
    detail = [{
        "type": "value_error",
        "loc": ["body", "psk"],
        "msg": "Value error, PSK too long",
        "input": "S3CR3T-" + "A" * 300,
        "ctx": {"error": "S3CR3T-leak"},
    }]
    out = _safe_validation_detail(detail)
    blob = json.dumps(out)
    assert "S3CR3T" not in blob
    assert "A" * 50 not in blob
    assert out[0]["msg"] == "Value error, PSK too long"
    assert "input" not in out[0] and "ctx" not in out[0]


# ----------------------------------------------------------------- lead 12

@pytest.mark.parametrize("host", ["::ffff:192.0.2.10", "::ffff:127.0.0.1"])
def test_reverseproxy_forward_target_mapped(monkeypatch, host):
    from modules.reverseproxy import router
    from core.settings.service import network_service

    async def port():
        return 7443
    monkeypatch.setattr(network_service, "_get_current_port", port)
    monkeypatch.setattr(router, "_local_addresses", lambda: {"192.0.2.10", "127.0.0.1", "::1"})

    import socket as _s
    monkeypatch.setattr(_s, "getaddrinfo",
                        lambda *a, **k: [(_s.AF_INET6, 1, 6, "", (host, 0, 0, 0))])

    with pytest.raises(HTTPException) as e:
        asyncio.run(router._check_forward_target(host, 7443))
    assert e.value.status_code == 400


# ----------------------------------------------------------------- lead 16

def test_wan_lock_uses_stored_name(monkeypatch):
    from core.network import router as nrouter

    stored = SimpleNamespace(id=1, wan_protection_enabled=True, wan_protection_interface="eth0")

    class Result:
        def scalar_one_or_none(self_):
            return stored

    class Sess:
        async def execute(self_, *a, **k):
            return Result()

    monkeypatch.setattr(nrouter, "get_default_interface", lambda: "eth1")  # route moved

    async def prov_none(_s):
        return SimpleNamespace(enabled=False, locked_interfaces=None, interface=None)
    from core.provisioning.service import provisioning_service
    monkeypatch.setattr(provisioning_service, "get_or_create_settings", prov_none)

    locked = asyncio.run(nrouter._locked_interfaces(Sess()))
    assert "eth0" in locked        # the stored WAN stays locked
    assert "eth1" not in locked    # the moved default route is not the lock


# ----------------------------------------------------------------- lead 10

def _plain_archive(tmp_path, name):
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as tar:
        for arcname, payload in (("config_manifest.json", b'{"version":"x"}'),
                                  ("core/users.json", b'[{"username":"probe","is_superuser":true}]')):
            data = payload
            ti = tarfile.TarInfo(arcname)
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
    path = os.path.join(tmp_path, name)
    with gzip.open(path, "wb") as f:
        f.write(inner.getvalue())
    return path


def test_plain_archive_refused_when_passphrase_set(tmp_path, monkeypatch):
    from core.backup import service, archive_crypto
    path = _plain_archive(str(tmp_path), "madmin-config-x.tar.gz")
    assert archive_crypto.archive_format(path) == "plain"

    async def pw(_session):
        return "a-configured-passphrase"
    monkeypatch.setattr(service, "_archive_passphrase", pw)

    with pytest.raises(archive_crypto.PassphraseRequired):
        asyncio.run(service._refuse_plaintext_downgrade(None, path))


def test_plain_archive_named_enc_refused(tmp_path, monkeypatch):
    from core.backup import service, archive_crypto
    path = _plain_archive(str(tmp_path), "madmin-config-x.tar.gz.enc")

    async def no_pw(_session):
        return None
    monkeypatch.setattr(service, "_archive_passphrase", no_pw)

    with pytest.raises(archive_crypto.WrongPassphrase):
        asyncio.run(service._refuse_plaintext_downgrade(None, path))


def test_plain_archive_allowed_without_encryption(tmp_path, monkeypatch):
    from core.backup import service
    path = _plain_archive(str(tmp_path), "madmin-config-x.tar.gz")

    async def no_pw(_session):
        return None
    monkeypatch.setattr(service, "_archive_passphrase", no_pw)

    # no passphrase configured and a .tar.gz name: legacy plain archive still ok
    asyncio.run(service._refuse_plaintext_downgrade(None, path))


# ----------------------------------------------------------------- lead 23

def test_public_ip_lookup_is_cached_and_offloaded(monkeypatch):
    from core.network import utils

    calls = {"n": 0}

    def blocking():
        calls["n"] += 1
        time.sleep(0.3)
        return "203.0.113.5"

    monkeypatch.setattr(utils, "get_public_ip", blocking)
    utils._public_ip_cache["ip"] = None
    utils._public_ip_cache["at"] = 0.0

    async def scenario():
        gaps = []
        stop = False

        async def ticker():
            last = time.monotonic()
            while not stop:
                await asyncio.sleep(0.01)
                now = time.monotonic()
                gaps.append(now - last)
                last = now

        t = asyncio.create_task(ticker())
        ip1 = await utils.get_public_ip_cached()
        ip2 = await utils.get_public_ip_cached()  # cached, no new blocking call
        await asyncio.sleep(0.02)
        return ip1, ip2, max(gaps)

    ip1, ip2, max_gap = asyncio.run(scenario())
    assert ip1 == ip2 == "203.0.113.5"
    assert calls["n"] == 1          # second call served from cache
    assert max_gap < 0.2            # the event loop never stalled on the 0.3s call
