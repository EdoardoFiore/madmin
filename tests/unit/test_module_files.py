"""A module's certificates and keys in a backup (2.37.0): named files through
madmind (mock), private ones only sealed, archives from before taken over."""
import asyncio
import base64
import json
from types import SimpleNamespace as NS

import pytest

from core import vault
from core.backup import module_files
from core.madmind.client import MOCK_KEY_ID, MockMadmindClient, mock_seal

HOST = "0f8fad5b-d9cb-469f-a165-70867728950e"


def b64(text):
    return base64.b64encode(text.encode()).decode()


@pytest.fixture
def mock(monkeypatch):
    m = MockMadmindClient()
    monkeypatch.setattr(module_files, "get_client", lambda: m)
    monkeypatch.setattr(vault, "get_client", lambda: m)
    monkeypatch.setattr(vault, "_key_id", MOCK_KEY_ID)
    return m


def test_there_and_back(mock, tmp_path):
    have = {"x509/a.pem": b64("CERT"), "private/a.key": b64("SECRET")}
    mock.module_files["strongswan"] = dict(have)
    assert asyncio.run(module_files.export("strongswan", str(tmp_path))) == 2
    text = (tmp_path / "files.json").read_text()
    assert b64("SECRET") not in text and ".module_file." in text
    mock.module_files.clear()
    assert asyncio.run(module_files.restore("strongswan", str(tmp_path), None)) == (2, [])
    assert mock.module_files["strongswan"] == have
    # nothing to carry: no file in the archive, nothing done on restore
    assert asyncio.run(module_files.export("dns", str(tmp_path / "none"))) == 0
    assert asyncio.run(module_files.restore("dns", str(tmp_path / "none"), None)) == (0, [])


def test_another_instances_key(mock, tmp_path):
    other = "00112233445566aa"
    (tmp_path / "files.json").write_text(json.dumps({"files": [
        {"name": "private/a.key", "sealed": mock_seal("module_file", b64("K"), other)},
        {"name": "x509/a.pem", "content": b64("C")}, {"name": 3}, "x"]}))
    count, warnings = asyncio.run(module_files.restore("strongswan", str(tmp_path), None))
    assert count == 1 and len(warnings) == 3 and "private/a.key" in warnings[2]
    count, _ = asyncio.run(module_files.restore("strongswan", str(tmp_path), {"key_id": other, "key": "x"}))
    assert count == 2 and mock.module_files["strongswan"]["private/a.key"] == b64("K")


def test_a_bad_entry_does_not_keep_the_others_out(mock, tmp_path):
    (tmp_path / "files.json").write_text(json.dumps({"files": [
        {"name": "x509/../swanctl.conf", "content": b64("x")},
        {"name": "private/plain", "content": b64("x")},
        {"name": "x509/a.pem", "content": b64("C")}]}))
    count, warnings = asyncio.run(module_files.restore("strongswan", str(tmp_path), None))
    assert (count, len(warnings)) == (1, 2)
    assert mock.module_files["strongswan"] == {"x509/a.pem": b64("C")}


def test_names_of_older_archives():
    live = f"etc/letsencrypt/live/madmin-{HOST}"
    assert module_files.old_name("reverseproxy", f"{live}/privkey.pem") == f"certs/{HOST}/privkey.pem"
    assert module_files.old_name("strongswan", "etc/swanctl/private/k") == "private/k"
    for module, rel in [("reverseproxy", f"{live}/chain.pem"), ("reverseproxy", f"{live}/README"),
                        ("reverseproxy", f"etc/letsencrypt/archive/madmin-{HOST}/privkey1.pem"),
                        ("reverseproxy", "etc/nginx-revproxy/htpasswd/x"), ("strongswan", "etc/swanctl/x509/d/k"),
                        ("strongswan", "etc/swanctl/conf.d/x.conf"), ("openvpn", "etc/swanctl/x509/a")]:
        assert module_files.old_name(module, rel) is None, rel


def test_older_archive(mock, tmp_path):
    base = tmp_path / "files/etc/swanctl"
    for name, text in [("x509/a.pem", "C"), ("private/a.key", "K"), ("conf.d/evil.conf", "x"), ("x509/empty", "")]:
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_text(text)
    (base / "x509/link").symlink_to("/etc/hostname")
    count, warnings = asyncio.run(module_files.restore("strongswan", str(tmp_path), None))
    assert count == 2 and len(warnings) == 1
    assert mock.module_files["strongswan"] == {"x509/a.pem": b64("C"), "private/a.key": b64("K")}


def test_restore_hook_takes_the_copies(tmp_path):
    from core.backup.service import _execute_restore_hook

    out = tmp_path / "out"
    (tmp_path / "new.py").write_text(f"async def run(s, files_dir=None):\n    open({str(out)!r}, 'w').write(str(files_dir))\n")
    (tmp_path / "old.py").write_text(f"def run(s):\n    open({str(out)!r}, 'w').write('old')\n")
    asyncio.run(_execute_restore_hook("new.py", tmp_path, NS(), "/x/files"))
    assert out.read_text() == "/x/files"
    asyncio.run(_execute_restore_hook("old.py", tmp_path, NS(), "/x/files"))
    assert out.read_text() == "old"
