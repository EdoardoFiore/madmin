"""The panel's nginx, root's crontab and the captures through madmind (2.34.0)."""
import asyncio
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import config
from core.cron.router import CronEntryItem
from core.cron.service import cron_service
from core.firewall import capture
from core.madmind import client as madmind
from core.settings import service as panel
from core.timeutil import utcnow


@pytest.fixture
def mock(monkeypatch):
    c = madmind.MockMadmindClient()
    for m in (panel, capture):
        monkeypatch.setattr(m, "get_client", lambda: c)
    monkeypatch.setattr("core.cron.service.get_client", lambda: c)
    return c


def _pem_key(key, password=None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, enc)


def _cert(key, name="panel.test"):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(7)
         .not_valid_before(utcnow() - timedelta(days=1)).not_valid_after(utcnow() + timedelta(days=30))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM)


def test_certificate_and_key_belong_together(mock):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ec.generate_private_key(ec.SECP256R1()), "ca.test")
    for key in (rsa_key, ec_key):
        chain, pem = panel.check_certificate(b"text before\n" + _cert(key), _pem_key(key), ca)
        assert chain.startswith("-----BEGIN CERTIFICATE-----") and chain.count("BEGIN CERTIFICATE") == 2
        assert pem.startswith("-----BEGIN PRIVATE KEY-----")
    # a chain given twice goes once
    assert panel.check_certificate(_cert(ec_key) + ca, _pem_key(ec_key), ca)[0].count("BEGIN") == 2
    for crt, key in ((_cert(rsa_key), _pem_key(ec_key)), (b"x", _pem_key(ec_key)), (_cert(ec_key), b"x"),
                     (_cert(ec_key), _pem_key(ec_key, b"secret"))):
        with pytest.raises(ValueError):
            asyncio.run(panel.network_service.upload_custom_cert(crt, key))
    assert mock.panel == []


def test_panel_changes(mock, monkeypatch, tmp_path):
    crt = tmp_path / "server.crt"
    conf = tmp_path / "madmin.conf"
    conf.write_text(f"server {{\n    listen 7443 ssl;\n    ssl_certificate {crt};\n"
                    f"    ssl_certificate_key {tmp_path}/server.key;\n}}\n")
    monkeypatch.setattr(panel, "NGINX_CONF_PATH", str(conf))
    net = panel.network_service

    async def run():
        assert (await net.get_network_settings()).certificate is None
        await net.renew_self_signed_cert()
        sent = mock.panel[-1]
        assert sent["change"] == "certificate"
        # what was sent is a pair, and is what the page shows
        panel.check_certificate(sent["certificate"].encode(), sent["key"].encode())
        crt.write_text(sent["certificate"])
        info = (await net.get_network_settings()).certificate
        assert info.is_self_signed and "madmin.local" in info.subject and info.days_remaining > 3600

        assert await net.update_port(8443)
        assert mock.panel[-1] == {"change": "port", "port": 8443}
        with pytest.raises(ValueError):
            await net.update_port(53)
        await net.update_public_download_block("https://vpn.example.org:9443")
        assert mock.panel[-1] == {"change": "public", "port": 9443}
        with pytest.raises(ValueError):
            await net.update_public_download_block("https://vpn.example.org:7443")
        await net.update_public_download_block(None)
        assert mock.panel[-1] == {"change": "public", "port": None}
    asyncio.run(run())


def test_cron(mock, monkeypatch, tmp_path):
    script = tmp_path / "job.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    monkeypatch.setattr(config.get_settings(), "cron_scripts_dir", str(tmp_path))
    mock.crontab = ["MAILTO=ops", "# a note"]

    async def run():
        await cron_service.add_entry("*/5  * * * *", "job.sh", ["it's"])
        entries = await cron_service.get_crontab()
        assert [e["id"] for e in entries] == [0, 1, 2]
        # lines that are not jobs do not break the list
        listed = [CronEntryItem(**e) for e in entries]
        assert listed[1].comment == "a note" and listed[0].schedule is None and listed[0].raw == "MAILTO=ops"
        assert entries[2]["schedule"] == "*/5 * * * *" and entries[2]["enabled"] is True
        assert entries[2]["command"].startswith("/opt/madmin/cron-scripts/job.sh ")
        await cron_service.toggle_entry(2)
        await cron_service.update_entry(2, "0 1 * * *", "../job.sh", [])
        job = (await cron_service.get_crontab())[2]
        assert job["enabled"] is False and job["schedule"] == "0 1 * * *"
        for bad in (("nope.sh", []), ("job.sh", ["50%"])):
            with pytest.raises(ValueError):
                await cron_service.add_entry("* * * * *", *bad)
        with pytest.raises(ValueError):
            await cron_service.delete_entry(9)
        with pytest.raises(madmind.MadmindError):
            await cron_service.toggle_entry(1)      # a note is not a job
        await cron_service.delete_entry(0)
        assert mock.crontab[0] == "# a note"
    asyncio.run(run())


def test_capture(mock):
    async def run():
        spec = capture.CaptureSpec(interface="any", max_packets=2, duration=30)
        sess = await capture.start(spec, "tcp", "u1", "admin")
        assert mock.captures[sess.remote]["filter"] == "tcp"
        evs = [e async for e in capture.events(sess)]
        assert evs[0]["t"] == "start" and evs[-1]["t"] == "end"
        assert evs[-1] == {"t": "end", "reason": "count", "packets": 2, "dropped": 0, "pcap": True, "error": None}
        assert sum(len(e["lines"]) for e in evs if e["t"] == "pkt") == 2
        assert len(b"".join([p async for p in capture.pcap(sess)])) == 26

        # a second capture of the same user replaces the first
        one = await capture.start(capture.CaptureSpec(), "", "u1", "admin")
        two = await capture.start(capture.CaptureSpec(), "", "u1", "admin")
        assert [e async for e in capture.events(one)][-1]["reason"] == "replaced"
        # the browser leaves: tcpdump is stopped all the same
        stream = capture.events(two)
        await anext(stream)
        await stream.aclose()
        await asyncio.sleep(0.05)
        assert two.end_reason == "client" and mock.captures[two.remote]["end"] == "stopped"

        two.ended_at = 1    # long ago
        await capture.cleanup_expired()
        assert capture.get_session(two.id) is None and two.remote not in mock.captures
    asyncio.run(run())


def test_capture_not_shown_lines_are_counted(mock, monkeypatch):
    real = mock.call

    async def call(method, params=None, timeout=None):
        if method == "capture_read":
            return {"lines": ["a", "  detail"] * 150, "next": 400, "lost": 100, "packets": 250, "bytes": 99,
                    "end": "size", "error": None}
        return await real(method, params, timeout)
    monkeypatch.setattr(mock, "call", call)

    async def run():
        sess = await capture.start(capture.CaptureSpec(), "", "u2", "admin")
        evs = [e async for e in capture.events(sess)]
        assert len(evs[1]["lines"]) == capture.LINES_PER_SECOND
        assert evs[-1]["reason"] == "size" and evs[-1]["dropped"] == 150
    asyncio.run(run())


def test_no_command_left():
    """Nothing of these three runs a command or writes a file any more."""
    import inspect

    from core.cron import service as cron
    for m in (panel, cron, capture):
        src = inspect.getsource(m)
        assert "subprocess" not in src and "atomic_write" not in src, m.__name__
