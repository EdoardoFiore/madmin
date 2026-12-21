"""Signed release index: the format (protocol.parse_index), the updater's
checks as root (madmin-update --index/--from-repo) and the backend's
(core.manager.updates): a repository cannot serve what the keys did not sign."""
import asyncio
import hashlib
import importlib.machinery
import importlib.util
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from config import get_settings
from core.manager import protocol, updates

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime.now(timezone.utc)


def iso(delta_days: float) -> str:
    return (NOW + timedelta(days=delta_days)).isoformat(timespec="seconds")


def entry(release_id="2.47.0+aaa", data=b"release", **over) -> dict:
    e = {"release_id": release_id, "version": release_id.split("+")[0],
         "file_sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data), "channel": "stable",
         "security": "none", "fixes": [], "published_at": iso(-1), "supported_until": iso(180)[:10],
         "withdrawn": False}
    e.update(over)
    return e


def index(*entries, serial=3, expires=120) -> dict:
    return {"format": 1, "serial": serial, "issued_at": iso(0), "expires": iso(expires),
            "releases": list(entries)}


@pytest.fixture
def key(tmp_path):
    k = Ed25519PrivateKey.generate()
    d = tmp_path / "keys"
    d.mkdir()
    (d / "test.pem").write_bytes(k.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return k, d


def signed(k, data: dict) -> tuple[bytes, bytes]:
    raw = json.dumps(data).encode()
    return raw, k.sign(raw)


# --- Format ---

def test_parse_index():
    idx = protocol.parse_index(json.dumps(index(entry(security="high", fixes=[
        {"id": "CVE-2026-1234", "component": "python:cryptography", "severity": "high"}]))).encode())
    assert idx["serial"] == 3 and idx["releases"][0]["fixes"][0]["component"] == "python:cryptography"
    assert protocol.index_entry(idx, "2.47.0+aaa")["security"] == "high"
    assert protocol.index_entry(idx, "2.46.0+bbb") is None
    assert not protocol.index_expired(idx)
    for bad in (
        index(entry(release_id="../x")),
        index(entry(version="2.48.0")),                       # release_id not of that version
        index(entry(channel="nightly")),
        index(entry(security="maybe")),
        index(entry(file_size=0)),
        index(entry(fixes=[{"id": "CVE-1", "component": "bash"}])),
        index(entry(withdrawn="no")),
        index(entry(), entry()),                              # repeated
        index(entry(), serial=0),
        {**index(entry()), "format": 2},
        {**index(entry()), "expires": iso(-1)},               # before issued_at
    ):
        with pytest.raises(protocol.ReleaseIndexError):
            protocol.parse_index(json.dumps(bad).encode())
    with pytest.raises(protocol.ReleaseIndexError):
        protocol.parse_index(b"x" * (protocol.INDEX_MAX + 1))


# --- The updater (root) ---

@pytest.fixture
def updater(tmp_path, key, monkeypatch):
    if shutil.which("openssl") is None:
        pytest.skip("openssl missing")
    loader = importlib.machinery.SourceFileLoader("madmin_update", str(ROOT / "scripts" / "madmin-update"))
    spec = importlib.util.spec_from_loader("madmin_update", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "KEY_DIRS", (str(key[1]),))
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(mod, "INDEX_SERIAL", str(tmp_path / "state" / "index-serial"))
    monkeypatch.setattr(mod, "CHANNEL_FILE", str(tmp_path / "channel"))
    return mod


def write_index(tmp_path, k, data: dict, sig: bytes = None) -> str:
    raw, good = signed(k, data)
    (tmp_path / "index.json").write_bytes(raw)
    (tmp_path / "index.json.sig").write_bytes(sig if sig is not None else good)
    return str(tmp_path / "index.json")


def test_updater_checks_the_file_before_opening_it(updater, key, tmp_path):
    k = key[0]
    release = tmp_path / "2.47.0+aaa.release"
    release.write_bytes(b"release")
    path = write_index(tmp_path, k, index(entry()))
    idx, e = updater.check_source(str(release), path, True)
    assert e["release_id"] == "2.47.0+aaa" and idx["_signed_by"] == "test.pem"

    release.write_bytes(b"releasf")                           # same size, other content
    with pytest.raises(updater.UpdateError, match="not in the signed index"):
        updater.check_source(str(release), path, True)
    release.write_bytes(b"release")

    path = write_index(tmp_path, k, index(entry(withdrawn=True)))
    with pytest.raises(updater.UpdateError, match="withdrawn"):
        updater.check_source(str(release), path, True)

    path = write_index(tmp_path, k, index(entry(channel="candidate")))
    with pytest.raises(updater.UpdateError, match="candidate"):
        updater.check_source(str(release), path, True)
    (tmp_path / "channel").write_text("candidate\n")
    assert updater.check_source(str(release), path, True)[1]["channel"] == "candidate"

    path = write_index(tmp_path, k, index(entry()), sig=Ed25519PrivateKey.generate().sign(b"x"))
    with pytest.raises(updater.UpdateError, match="not signed"):
        updater.check_source(str(release), path, True)

    path = write_index(tmp_path, k, index(entry(), expires=-1))
    with pytest.raises(updater.UpdateError):
        updater.check_source(str(release), path, True)


def test_updater_serial_ratchet(updater, key, tmp_path):
    k = key[0]
    release = tmp_path / "r.release"
    release.write_bytes(b"release")
    # no index ever accepted: a release from a repository without one passes
    assert updater.check_source(str(release), None, True) is None
    idx, _ = updater.check_source(str(release), write_index(tmp_path, k, index(entry(), serial=5)), True)
    updater.accept_index(idx)
    assert updater.accepted_serial() == 5
    with pytest.raises(updater.UpdateError, match="need one"):
        updater.check_source(str(release), None, True)
    # by hand (root): free
    assert updater.check_source(str(release), None, False) is None
    with pytest.raises(updater.UpdateError, match="older"):
        updater.check_source(str(release), write_index(tmp_path, k, index(entry(), serial=4)), True)
    assert updater.check_source(str(release), write_index(tmp_path, k, index(entry(), serial=5)), True)


# --- The backend ---

@pytest.fixture
def backend(tmp_path, key, monkeypatch):
    monkeypatch.setattr(get_settings(), "data_dir", str(tmp_path / "data"))
    monkeypatch.setattr(updates, "KEY_DIRS", (str(key[1]),))
    monkeypatch.setattr(updates, "CHANNEL_FILE", str(tmp_path / "channel"))
    monkeypatch.setattr(updates, "build_info", lambda: {"release_id": "2.47.0+aaa", "layout": 1})
    monkeypatch.setattr(updates, "MADMIN_VERSION", "2.47.0")
    monkeypatch.setattr(updates, "_status", {"checked_at": None, "error": None})
    return key[0]


def test_backend_verifies_with_the_installed_keys(backend):
    raw, sig = signed(backend, index(entry()))
    assert updates.verify(raw, sig)["_signed_by"] == "test.pem"
    with pytest.raises(protocol.ReleaseIndexError, match="non firmato"):
        updates.verify(raw, Ed25519PrivateKey.generate().sign(raw))
    with pytest.raises(protocol.ReleaseIndexError):
        updates.verify(raw + b" ", sig)


def test_backend_never_rolls_the_index_back(backend):
    raw5, sig5 = signed(backend, index(entry(), serial=5))
    assert updates.save(raw5, sig5, updates.verify(raw5, sig5))
    assert not updates.save(raw5, sig5, updates.verify(raw5, sig5))
    raw4, sig4 = signed(backend, index(entry(), serial=4))
    with pytest.raises(updates.RepositoryError, match="più vecchio"):
        updates.save(raw4, sig4, updates.verify(raw4, sig4))
    assert updates.cached()["serial"] == 5


def test_summary(backend, tmp_path):
    fixes = [{"id": "CVE-2026-1", "component": "madmin", "severity": "critical"}]
    raw, sig = signed(backend, index(
        entry(supported_until=iso(10)[:10]),
        entry("2.47.1+bbb", b"r2", security="critical", fixes=fixes),
        entry("2.48.0+ccc", b"r3", channel="candidate"),
        entry("2.47.2+ddd", b"r4", withdrawn=True),
        entry("2.46.0+eee", b"r5"),
    ))
    updates.save(raw, sig, updates.verify(raw, sig))
    s = updates.summary()
    assert s["current"]["supported_until"] == iso(10)[:10] and s["eol_warn"] and 8 <= s["eol_days"] <= 10
    assert [r["release_id"] for r in s["newer"]] == ["2.47.1+bbb"]
    assert s["security"] == "critical" and s["fixes"][0]["id"] == "CVE-2026-1"
    (tmp_path / "channel").write_text("candidate")
    assert [r["release_id"] for r in updates.summary()["newer"]] == ["2.48.0+ccc", "2.47.1+bbb"]


def test_no_repository_no_index(backend):
    s = asyncio.run(updates.refresh())
    assert s["source"] is None and s["index"] is None and s["error"] is None
    assert asyncio.run(updates.fetch_for_install(str(Path(get_settings().data_dir) / "downloads"))) is False


def test_no_api_adds_release_keys():
    """The release keys are root's: only updates.py names their directories
    in the backend and madmind, and it only reads them."""
    found = [p for p in list((ROOT / "backend").rglob("*.py")) + list((ROOT / "madmind").rglob("*.rs"))
             if any(m in p.read_text(errors="ignore") for m in ("release-keys.d", "updater/keys"))]
    assert [p.name for p in found] == ["updates.py"]
    text = found[0].read_text()
    assert "write" not in text[text.index("def _trusted_keys"):text.index("def verify")]


# --- Fixes suggested by the manager (index draft) ---

def test_py_version_order():
    order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1.dev1", "1.0rc1", "1.0", "1.0.post1.dev1", "1.0.post1",
             "1.0.1", "1.10", "2.0+local"]
    keys = [protocol.py_version_key(v) for v in order]
    assert keys == sorted(keys) and None not in keys
    assert protocol.py_version_key("1.0") == protocol.py_version_key("1.0.0")
    # not comparable: fixes nothing
    assert protocol.py_version_key("1!2.0") is None and protocol.py_version_key("latest") is None


def test_fixes_for_matches_the_release_versions():
    suggested = [
        {"id": "CVE-2026-1", "component": "python:cryptography", "severity": "high", "fixed_version": "44.0.1"},
        {"id": "CVE-2026-2", "component": "python:jinja2", "severity": "critical", "fixed_version": "3.2"},
        {"id": "CVE-2026-3", "component": "python:typing-extensions", "severity": "medium", "fixed_version": "4"},
        {"id": "CVE-2026-1", "component": "python:cryptography", "severity": "high", "fixed_version": "44.0.1"},
        {"id": "bad id!", "component": "python:x", "fixed_version": "1"},
        {"id": "CVE-2026-4", "component": "os", "fixed_version": "1"},
        "junk",
    ]
    fixes = protocol.fixes_for(suggested, {"cryptography": "44.0.2", "Jinja2": "3.1.9",
                                           "typing_extensions": "4.12.0"})
    assert fixes == [{"id": "CVE-2026-1", "component": "python:cryptography", "severity": "high"},
                     {"id": "CVE-2026-3", "component": "python:typing-extensions", "severity": "medium"}]
    assert protocol.security_for(fixes) == "high"
    assert protocol.security_for([{"severity": "medium"}]) == "none"
    assert protocol.fixes_for(suggested, None) == [] and protocol.fixes_for(None, {"jinja2": "9"}) == []
    # what the index accepts
    protocol.parse_index(json.dumps(index(entry(fixes=fixes, security="high"))).encode())


def test_suggested_fixes_are_not_part_of_the_index():
    raw = index(entry())
    raw[protocol.DRAFT_SUGGESTED] = [{"id": "CVE-2026-1", "component": "python:a", "fixed_version": "1"}]
    assert protocol.DRAFT_SUGGESTED not in protocol.parse_index(json.dumps(raw).encode())


# --- Release signatures: raw Ed25519 or the MADMIN-SIG container, one per algorithm ---

def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa.MLDSA65PrivateKey.generate()
    except (ImportError, AttributeError, Exception):
        pytest.skip("ML-DSA not available in cryptography")


def _der(k) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _trusted(*named):
    return [(n, protocol.key_algorithm(_der(k)), protocol.key_id(_der(k)), k.public_key()) for n, k in named]


def _verifier(data):
    def verify(key, alg, sig):
        try:
            key.verify(sig, data)
            return True
        except Exception:
            return False
    return verify


def test_signature_formats_and_rule():
    ed, ml = Ed25519PrivateKey.generate(), _mldsa()
    assert protocol.key_algorithm(_der(ed)) == "ed25519" and protocol.key_algorithm(_der(ml)) == "ml-dsa-65"
    assert protocol.key_algorithm(b"\x30\x03\x02\x01\x00") is None and protocol.key_algorithm(b"") is None
    data = b"index bytes"
    raw_ed = protocol.build_signatures([("ed25519", protocol.key_id(_der(ed)), ed.sign(data))])
    assert len(raw_ed) == 64                                   # the form older updaters read
    hybrid = protocol.build_signatures([("ed25519", protocol.key_id(_der(ed)), ed.sign(data)),
                                        ("ml-dsa-65", protocol.key_id(_der(ml)), ml.sign(data))])
    assert hybrid.startswith(protocol.SIG_MAGIC) and len(hybrid) <= protocol.SIG_MAX
    only_ed, only_ml, both = _trusted(("ed", ed)), _trusted(("ml", ml)), _trusted(("ed", ed), ("ml", ml))
    assert protocol.check_signatures(raw_ed, only_ed, _verifier(data)) == ["ed"]
    assert protocol.check_signatures(hybrid, only_ed, _verifier(data)) == ["ed"]   # the way to ML-DSA
    assert protocol.check_signatures(hybrid, both, _verifier(data)) == ["ed", "ml"]
    for sig, keys in ((raw_ed, both), (raw_ed, only_ml), (hybrid, both[:0])):
        with pytest.raises(protocol.SignatureError):
            protocol.check_signatures(sig, keys, _verifier(data))
    # both signatures needed: a valid Ed25519 one does not make up for a bad ML-DSA one
    with pytest.raises(protocol.SignatureError, match="ml-dsa-65"):
        protocol.check_signatures(hybrid, both, lambda k, a, s: a == "ed25519" and _verifier(data)(k, a, s))
    for bad in (b"", b"x" * 63, protocol.SIG_MAGIC, protocol.SIG_MAGIC + b"ed25519 nothex AAAA\n",
                protocol.SIG_MAGIC + b"ed25519 0123456789abcdef AAAA\n", b"x" * (protocol.SIG_MAX + 1)):
        with pytest.raises(protocol.SignatureError):
            protocol.parse_signatures(bad)


def test_updater_needs_a_signature_per_trusted_algorithm(updater, tmp_path, monkeypatch):
    ml = _mldsa()
    if subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True
                      ).stdout.upper().find("ML-DSA") < 0:
        pytest.skip("openssl without ML-DSA")
    ed = Ed25519PrivateKey.generate()
    d = tmp_path / "hybrid-keys"
    d.mkdir()
    for name, k in (("ed.pem", ed), ("ml.pem", ml)):
        (d / name).write_bytes(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(updater, "KEY_DIRS", (str(d),))
    data = tmp_path / "data"
    data.write_bytes(b"manifest bytes")
    sig = tmp_path / "data.sig"
    sig.write_bytes(protocol.build_signatures([("ed25519", protocol.key_id(_der(ed)), ed.sign(b"manifest bytes")),
                                               ("ml-dsa-65", protocol.key_id(_der(ml)), ml.sign(b"manifest bytes"))]))
    assert updater.signed_by(str(data), str(sig)) == "ed.pem+ml.pem"
    sig.write_bytes(ed.sign(b"manifest bytes"))                # Ed25519 alone: the ML-DSA key is trusted too
    assert updater.signed_by(str(data), str(sig)) is None
