"""Secrets sealed by madmind (2.26.0): the backend helpers, the mock's
sealing, and a restore that seals the blobs again under the local key."""
import asyncio

import pytest

from core import vault
from core.madmind.client import MOCK_KEY_ID, MadmindError, MockMadmindClient, mock_open, mock_seal

KEY = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
OTHER = "0123456789abcdef"


def test_split_and_check():
    blob = mock_seal("ipsec_psk", "secret")
    assert vault.split(blob) == (MOCK_KEY_ID, "ipsec_psk")
    assert vault.is_sealed(blob) and not vault.plain(blob) and vault.plain("secret")
    assert not vault.plain("") and not vault.plain(None)
    for bad in ("secret", "mms1.XYZ.ipsec_psk.abc", f"mms1.{MOCK_KEY_ID}.nope.abc", f"mms1.{MOCK_KEY_ID}.wg_psk.a b"):
        assert vault.split(bad) is None
    assert vault.check(blob, "ipsec_psk", MOCK_KEY_ID) == blob
    for value, kind, key_id in ((blob, "wg_psk", MOCK_KEY_ID), (blob, "ipsec_psk", OTHER), ("secret", "ipsec_psk",
                                                                                            MOCK_KEY_ID)):
        with pytest.raises(ValueError):
            vault.check(value, kind, key_id)


def test_mock_refuses_what_madmind_refuses():
    m = MockMadmindClient("/nonexistent")
    with pytest.raises(MadmindError):
        asyncio.run(m.call("secret_seal", {"kind": "wg_psk", "value": "short"}))
    with pytest.raises(MadmindError):
        asyncio.run(m.call("secret_seal", {"kind": "ovpn_password", "value": "a\nb"}))
    # a key block may span lines
    assert asyncio.run(m.call("secret_seal", {"kind": "ovpn_key", "value": "a\nb"}))["sealed"]
    with pytest.raises(MadmindError):
        asyncio.run(m.call("secret_generate", {"kind": "ipsec_psk"}))
    # a blob of one kind never opens as another
    spec = {"connections": [{"name": "x", "psk": {"secret": mock_seal("wg_psk", KEY), "owners": []}}]}
    with pytest.raises(MadmindError):
        asyncio.run(m.call("ipsec_apply", spec))


def test_reseal():
    local = mock_seal("wg_psk", KEY)
    foreign = mock_seal("wg_psk", KEY, OTHER)
    unknown = mock_seal("wg_psk", KEY, "fedcba9876543210")
    out = asyncio.run(vault.reseal({"key_id": OTHER, "key": "x"}, [local, foreign, unknown]))
    assert out[0] == local and out[2] is None
    assert vault.split(out[1]) == (MOCK_KEY_ID, "wg_psk") and mock_open("wg_psk", out[1]) == KEY
    # without the archive's key: only the local ones are kept
    assert asyncio.run(vault.reseal(None, [local, foreign])) == [local, None]


def test_backup_reseals_rows():
    from core.backup.service import _reseal_secrets

    foreign = mock_seal("ovpn_key", "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----", OTHER)
    tables = {
        "wg_client": [{"name": "a", "private_key": mock_seal("wg_client", KEY, OTHER), "preshared_key": None}],
        "ovpn_instance": [{"id": "c", "imported_config": f"client\n<key>\n{foreign}\n</key>\n", "port": 1}],
    }
    dropped = asyncio.run(_reseal_secrets(tables, {"key_id": OTHER, "key": "x"}))
    assert dropped == 0
    assert vault.split(tables["wg_client"][0]["private_key"])[0] == MOCK_KEY_ID
    profile = tables["ovpn_instance"][0]["imported_config"]
    assert OTHER not in profile and f"mms1.{MOCK_KEY_ID}.ovpn_key." in profile

    # an archive without passphrase (no key): foreign secrets are emptied
    tables = {"ipsec_tunnel": [{"psk": mock_seal("ipsec_psk", "p", OTHER)}, {"psk": "plain-from-1.x"}]}
    assert asyncio.run(_reseal_secrets(tables, None)) == 1
    assert tables["ipsec_tunnel"] == [{"psk": ""}, {"psk": "plain-from-1.x"}]


def test_read_secrets_key(tmp_path):
    from core.backup.service import _read_secrets_key

    p = tmp_path / "k.json"
    assert _read_secrets_key(str(p)) is None
    p.write_text('{"key_id": "0123456789abcdef", "key": "abc"}')
    assert _read_secrets_key(str(p)) == {"key_id": OTHER, "key": "abc"}
    for bad in ('[]', '{"key_id": "XYZ", "key": "abc"}', '{"key_id": "0123456789abcdef", "key": ""}', "nope"):
        p.write_text(bad)
        assert _read_secrets_key(str(p)) is None
