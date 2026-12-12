"""config.build_info: what the manager is told about this installation
(version, build, layout). The updaters up to 2.43.0 left manifest.json 0600
root and the backend (user madmin) could not read it: the release looked
like a development checkout (build "dev", layout 0) and the manager refused
OS actions and updates."""
import json
import os

import config


def _release(tmp_path, name: str, manifest=None, readable=True):
    root = tmp_path / "releases" / name
    (root / "backend").mkdir(parents=True)
    path = root / "manifest.json"
    if manifest is not None:
        path.write_text(json.dumps(manifest))
        if not readable:
            os.chmod(path, 0)
    return str(path), str(root / "backend")


def test_manifest_read(tmp_path):
    rid = f"{config.MADMIN_VERSION}+abcdef123456"
    path, backend = _release(tmp_path, rid, {"build": "abcdef123456", "layout": 1})
    assert config._read_build(path, backend) == {
        "version": config.MADMIN_VERSION, "build": "abcdef123456", "release_id": rid, "layout": 1}


def test_unreadable_manifest_falls_back_to_the_release_directory(tmp_path, monkeypatch):
    rid = f"{config.MADMIN_VERSION}+a0aea25939b0"
    path, backend = _release(tmp_path, rid, {"build": "a0aea25939b0", "layout": 1}, readable=False)
    real_open = open

    def denied(p, *a, **kw):                     # root in CI reads a 0000 file anyway
        if p == path:
            raise PermissionError(13, "Permission denied")
        return real_open(p, *a, **kw)

    monkeypatch.setattr("builtins.open", denied)
    info = config._read_build(path, backend)
    assert info["build"] == "a0aea25939b0" and info["layout"] == 1 and info["release_id"] == rid


def test_through_the_current_symlink(tmp_path):
    rid = f"{config.MADMIN_VERSION}+0123456789ab"
    _, backend = _release(tmp_path, rid)
    os.symlink(tmp_path / "releases" / rid, tmp_path / "current")
    info = config._read_build(str(tmp_path / "current" / "manifest.json"), str(tmp_path / "current" / "backend"))
    assert info["build"] == "0123456789ab" and info["layout"] == 1


def test_development_checkout(tmp_path):
    (tmp_path / "madmin" / "backend").mkdir(parents=True)
    info = config._read_build(str(tmp_path / "madmin" / "manifest.json"), str(tmp_path / "madmin" / "backend"))
    assert info["build"] == "dev" and info["layout"] == 0


def test_directory_of_another_version_is_not_trusted(tmp_path):
    _, backend = _release(tmp_path, "1.0.0+abcdef1")
    info = config._read_build(str(tmp_path / "nothing.json"), backend)
    assert info["build"] == "dev" and info["layout"] == 0
