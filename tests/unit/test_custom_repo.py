"""Release repository chosen by a standalone instance (repo.json, kind
custom): what is accepted, where it is kept, when it is used."""
import os
import ssl
import stat
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from config import get_settings
from core.manager import identity as ident, router, update, updates


@pytest.fixture(autouse=True)
def data_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path))
    return tmp_path


def ca_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "repo CA")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_url_rules():
    assert ident.check_custom_url(" https://repo.example:8443/repo/ ") == "https://repo.example:8443/repo"
    for bad in ("", "http://repo.example/repo", "ftp://x", "https://", "https://u:p@repo.example/repo",
                "https://repo.example/repo?x=1", "https://repo.example/repo#f", "https://repo.example:99999/",
                "https://repo.example/re po", "https://repo.example/a\nb", "https://" + "a" * 300):
        with pytest.raises(ValueError):
            ident.check_custom_url(bad)


def test_ca_rules():
    pem = ca_pem()
    assert ident.check_custom_ca(pem).startswith(b"-----BEGIN CERTIFICATE-----")
    for bad in ("not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "x" * 70000):
        with pytest.raises(ValueError):
            ident.check_custom_ca(bad)


def test_saved_private_and_removed(data_dir):
    pem = ident.check_custom_ca(ca_pem())
    repo = ident.save_custom_repo("https://repo.example/repo/", "security_auto", pem, "ann")
    assert repo["url"] == "https://repo.example/repo" and repo["check"] == "security_auto" and repo["ca"]
    for name in ("repo.json", "repo_ca.pem"):
        assert stat.S_IMODE(os.stat(data_dir / "manager" / name).st_mode) == 0o600
    # not the old manager's repository: that one needs kind manager
    assert ident.load_repo() is None
    ctx = ident.custom_repo_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    # saved again without a CA: the system's CAs, still verified
    ident.save_custom_repo("https://repo.example/repo", "notify", None, "ann")
    assert not (data_dir / "manager" / "repo_ca.pem").exists()
    ctx = ident.custom_repo_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    ident.remove_repo()
    assert ident.load_custom_repo() is None and not (data_dir / "manager" / "repo.json").exists()
    with pytest.raises(ValueError):
        ident.save_custom_repo("https://repo.example/repo", "always", None, "ann")


def test_tampered_file_is_ignored(data_dir):
    ident.save_custom_repo("https://repo.example/repo", "notify", None, "ann")
    for raw in (b'{"kind": "custom", "url": "http://evil/", "check": "notify"}',
                b'{"kind": "custom", "url": "https://repo.example", "check": "everything"}', b"[]", b"{"):
        ident.write_private("repo.json", raw)
        assert ident.load_custom_repo() is None and updates.source() is None


def test_source_only_for_a_standalone(monkeypatch):
    ident.save_custom_repo("https://repo.example/repo", "notify", None, "ann")
    src = updates.source()
    assert src["kind"] == "custom" and src["check"] == "notify" and updates.custom_check() == "notify"
    assert not updates.forced(src)
    assert update.release_url(src, "2.50.0+abc") == "https://repo.example/repo/releases/2.50.0%2Babc.release"

    class Revoked:
        revoked = True
    # an identity, even revoked, is not standalone: the custom repository is not used
    monkeypatch.setattr(ident, "load_identity", lambda: Revoked())
    assert updates.source() is None and updates.custom_check() is None
    with pytest.raises(HTTPException) as e:
        router._standalone()
    assert e.value.status_code == 409


def test_only_a_standalone_chooses(monkeypatch):
    router._standalone()                            # nothing here: allowed
    monkeypatch.setattr(ident, "load_pending", lambda: {"request_id": "r"})
    with pytest.raises(HTTPException):
        router._standalone()
    monkeypatch.setattr(ident, "load_pending", lambda: None)
    monkeypatch.setattr(ident, "load_repo", lambda: {"kind": "manager", "url": "https://m"})
    with pytest.raises(HTTPException):
        router._standalone()
