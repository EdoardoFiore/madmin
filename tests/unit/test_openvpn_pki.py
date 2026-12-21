"""The OpenVPN PKI through madmind (2.27.0): CA, certificates, CRL and
profiles made by madmind (mock), keys kept sealed in the rows; the easy-rsa
files of older instances read once."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

from core import vault
from core.madmind.client import MOCK_KEY_ID
from core.timeutil import utcnow
from modules.openvpn import pki


def _instance(**kw):
    base = dict(id="office", protocol="udp", port=1194, cipher="AES-256-GCM", auth="SHA256", tls_version_min="1.2",
                ca_cert=None, ca_key=None, ca_cert_expiry=None, server_cert=None, server_key=None, server_serial=None,
                server_cert_expiry=None, tls_server_key=None, crl=None, crl_next_update=None, crl_number=0,
                revoked_serials=[])
    base.update(kw)
    return NS(**base)


def _client(**kw):
    base = dict(name="alice", cert=None, key=None, cert_serial=None, cert_expiry=None, cert_fingerprint=None)
    base.update(kw)
    return NS(**base)


def _kind(value):
    return vault.split(value)[1]


def test_create_issue_revoke():
    inst = _instance()
    asyncio.run(pki.create(inst, "Office CA", 3650))
    assert pki.has_pki(inst) and inst.ca_cert.startswith("-----BEGIN CERTIFICATE")
    assert (_kind(inst.ca_key), _kind(inst.server_key), _kind(inst.tls_server_key)) == \
        ("ovpn_ca_key", "ovpn_server_key", "ovpn_tls_server")
    assert vault.split(inst.ca_key)[0] == MOCK_KEY_ID
    assert inst.crl_number == 1 and inst.revoked_serials == [] and inst.server_serial
    assert inst.server_cert_expiry > utcnow() + timedelta(days=3000)

    alice = _client()
    asyncio.run(pki.issue_client(inst, alice, 825))
    assert _kind(alice.key) == "ovpn_client_key" and alice.cert_serial and alice.cert_fingerprint
    profile = asyncio.run(pki.client_profile(inst, alice, "vpn.example.com"))
    assert "remote vpn.example.com 1194" in profile and "<key>\n-----BEGIN PRIVATE KEY-----" in profile
    assert "<tls-crypt-v2>" in profile and inst.ca_cert.strip() in profile

    serial = alice.cert_serial
    asyncio.run(pki.revoke_client(inst, alice))
    assert alice.key is None and [r["serial"] for r in inst.revoked_serials] == [serial]
    assert serial in inst.crl and inst.crl_number == 2
    with pytest.raises(pki.PkiError):
        asyncio.run(pki.client_profile(inst, alice, "vpn.example.com"))
    # revoking twice lists the serial once
    asyncio.run(pki.revoke(inst, serial))
    assert len(inst.revoked_serials) == 1

    # a renewed server certificate: the old one revoked
    old = inst.server_serial
    asyncio.run(pki.renew_server(inst, 3650))
    assert inst.server_serial != old and old in [r["serial"] for r in inst.revoked_serials]


def test_crl_renewal():
    inst = _instance()
    asyncio.run(pki.create(inst, "CA", 3650))
    assert asyncio.run(pki.renew_crl_if_needed(inst)) is False
    inst.crl_next_update = utcnow() + timedelta(days=10)
    number = inst.crl_number
    assert asyncio.run(pki.renew_crl_if_needed(inst)) is True and inst.crl_number == number + 1
    # without a CA key (a restore without passphrase) nothing is signed
    assert asyncio.run(pki.renew_crl_if_needed(_instance())) is False


def test_server_key_never_in_a_profile():
    inst = _instance()
    asyncio.run(pki.create(inst, "CA", 3650))
    client = _client(cert=inst.server_cert, key=inst.server_key)
    from core.madmind.client import MadmindError
    with pytest.raises((pki.PkiError, MadmindError)):
        asyncio.run(pki.client_profile(inst, client, "vpn.example.com"))


def _certificate(serial: int) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(serial).not_valid_before(now).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_easy_rsa_files():
    pem = _certificate(0xABCDEF)
    # easy-rsa's issued certificates start with a text dump
    assert pki._first_cert("Certificate:\n    Data: ...\n" + pem) == pem
    with pytest.raises(ValueError):
        pki._first_cert("no certificate")
    serial, not_after, fp = pki._cert_info(pem)
    assert serial == "ABCDEF" and not_after > utcnow() and len(fp) == 95
    index = ("V\t360101000000Z\t\t01\tunknown\t/CN=a\n"
                     "R\t360101000000Z\t261208101500Z\t0a1b\tunknown\t/CN=b\n"
                     "R\t360101000000Z\tbad\tFF\tunknown\t/CN=c\n")
    revoked = pki._revoked_from_index(index)
    assert [r["serial"] for r in revoked] == ["0A1B", "FF"]
    assert revoked[0]["revoked_at"] == int(datetime(2026, 12, 8, 10, 15, tzinfo=timezone.utc).timestamp())
    assert pki._revoked_from_index(None) == []


class Rows:
    """A session that answers with the instances, then with the clients."""

    def __init__(self, instances, clients):
        self.instances, self.clients, self.commits = instances, clients, 0

    async def execute(self, query):
        rows = self.clients if "ovpn_client" in str(query) else self.instances
        return NS(scalars=lambda: NS(all=lambda: rows))

    async def commit(self):
        self.commits += 1


@pytest.fixture
def mock(monkeypatch, tmp_path):
    from config import get_settings
    from core.madmind.client import MockMadmindClient
    m = MockMadmindClient()
    monkeypatch.setattr(vault, "get_client", lambda: m)
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path / "data"))
    return m


INDEX = "R\t360101000000Z\t261208101500Z\t0a1b\tunknown\t/CN=b\n"


def test_taken_over_from_disk_then_removed(mock, monkeypatch):
    from core.madmind.client import mock_seal
    mock.ovpn_legacy["office"] = {
        "ca": _certificate(1), "cert": "text\n" + _certificate(2), "index": INDEX,
        "ca_key": mock_seal("ovpn_ca_key", "K"), "key": mock_seal("ovpn_server_key", "K"),
        "tls_crypt_v2": mock_seal("ovpn_tls_server", "K"),
        "clients": [{"name": n, "cert": _certificate(3), "key": mock_seal("ovpn_client_key", "K")}
                    for n in ("alice", "gone")]}
    office, broken = _instance(), _instance(id="broken")
    alice, gone, bob = _client(revoked=False), _client(name="gone", revoked=True), _client(name="bob", revoked=False)
    rows = Rows([office, broken], [alice, gone, bob])

    async def run():
        assert await pki.migrate_from_files(rows) == 1
        assert pki.has_pki(office) and not broken.ca_key
        assert [r["serial"] for r in office.revoked_serials] == ["0A1B"] and "0A1B" in office.crl
        assert alice.cert_serial == "3" and _kind(alice.key) == "ovpn_client_key"
        assert gone.cert is None and bob.cert is None
        # kept for a rollback, then removed; one never taken over stays
        assert await pki.cleanup_files(rows) == 0 and "office" in mock.ovpn_legacy
        monkeypatch.setattr(pki, "KEEP_FILES_DAYS", -1)
        mock.ovpn_legacy["broken"] = {}
        assert await pki.cleanup_files(rows) == 1 and list(mock.ovpn_legacy) == ["broken"]
        assert pki._taken() == {}
    asyncio.run(run())


def test_taken_by_an_earlier_release_removed_at_once(mock):
    inst = _instance()
    asyncio.run(pki.create(inst, "CA", 3650))
    mock.ovpn_legacy["office"] = {}
    assert asyncio.run(pki.cleanup_files(Rows([inst], []))) == 1


def test_taken_over_from_an_archive(mock, tmp_path):
    base = tmp_path / "files/etc/openvpn/server/office"
    for name, text in [("easy-rsa/pki/ca.crt", _certificate(1)), ("easy-rsa/pki/private/ca.key", "K\n"),
                       ("easy-rsa/pki/issued/server_office.crt", _certificate(2)),
                       ("easy-rsa/pki/private/server_office.key", "K\n"), ("easy-rsa/pki/index.txt", INDEX),
                       ("easy-rsa/pki/issued/alice.crt", _certificate(3)),
                       ("easy-rsa/pki/private/alice.key", "K\n"), ("tls-crypt-v2.key", "K\n")]:
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_text(text)
    office, alice = _instance(), _client(revoked=False)
    hostile = _instance(id="../../x")
    rows = Rows([hostile, office], [alice])
    assert asyncio.run(pki.migrate_from_files(rows, str(tmp_path / "files"))) == 1
    assert pki.has_pki(office) and alice.cert_serial == "3" and not hostile.ca_key
    assert pki._taken() == {}      # nothing on disk to remove later
