"""
A module's certificates and keys in a configuration backup (MADMIN 2.37.0).

madmind reads and writes them (`module_files_read`, `module_files_write`):
the backend names files, never paths, and sees a private key only sealed
(`module_file`, core.vault). In the archive they are
`modules/<id>/files.json`: {"files": [{name, content | sealed}]}. The sealed
ones open on this instance, or on another one with the key an encrypted
archive carries, as the secrets in the rows.

An archive from before 2.37.0 holds copies of the files themselves
(`modules/<id>/files/etc/...`, keys in clear): `from_copies` turns them into
the same list. What the module does not keep any more is left out quietly.
"""
import base64
import json
import logging
import os
from typing import Optional

from core import vault
from core.madmind.client import MadmindError, get_client

logger = logging.getLogger(__name__)

FILES_JSON = "files.json"
KIND = "module_file"
MAX_FILE = 48 * 1024     # madmind-api files::FILE_MAX

# Where the copies of an older archive were: prefix -> (prefix of the name, files)
_OLD = {
    "strongswan": {"etc/swanctl/x509/": "x509/", "etc/swanctl/x509ca/": "x509ca/",
                   "etc/swanctl/private/": "private/"},
    "reverseproxy": {"etc/letsencrypt/live/madmin-": "certs/"},
}
_LINEAGE = ("fullchain.pem", "privkey.pem")


def is_private(name: str) -> bool:
    return name.startswith("private/") or name.endswith("/privkey.pem")


async def export(module: str, dest_dir: str) -> int:
    """Write the module's files into the archive being made; how many."""
    reply = await get_client().call("module_files_read", {"module": module}, timeout=60.0)
    for w in reply.get("warnings") or []:
        logger.warning(f"Config export, {module}: {w}")
    files = reply.get("files") or []
    if files:
        path = os.path.join(dest_dir, FILES_JSON)
        with open(path, "w") as f:
            json.dump({"files": files}, f)
    return len(files)


def old_name(module: str, rel_path: str) -> Optional[str]:
    """The name of a copy found in an older archive, None when not kept."""
    for prefix, to in _OLD.get(module, {}).items():
        if rel_path.startswith(prefix):
            name = to + rel_path[len(prefix):]
            if name.count("/") != to.count("/") + (1 if to == "certs/" else 0):
                return None
            if to == "certs/" and name.rsplit("/", 1)[1] not in _LINEAGE:
                return None
            return name
    return None


async def from_copies(module: str, files_dir: str) -> tuple[list[dict], list[str]]:
    """(files, warnings) of an older archive's copies, private ones sealed."""
    files, warnings = [], []
    for root, _dirs, entries in os.walk(files_dir):
        for entry in sorted(entries):
            src = os.path.join(root, entry)
            name = old_name(module, os.path.relpath(src, files_dir))
            # a link would read a file of this machine, not of the archive
            if name is None or os.path.islink(src) or not os.path.isfile(src):
                continue
            size = os.path.getsize(src)
            if not 0 < size <= MAX_FILE:
                warnings.append(f"{name}: vuoto o troppo grande, ignorato")
                continue
            with open(src, "rb") as f:
                text = base64.b64encode(f.read()).decode()
            if is_private(name):
                files.append({"name": name, "sealed": await vault.seal(KIND, text)})
            else:
                files.append({"name": name, "content": text})
    return files, warnings


async def _from_json(path: str, secrets_key: Optional[dict]) -> tuple[list[dict], list[str]]:
    with open(path) as f:
        listed = json.load(f).get("files")
    files, warnings = [], []
    sealed = []
    for e in listed if isinstance(listed, list) else []:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str):
            warnings.append("voce non valida in files.json, ignorata")
        elif isinstance(e.get("sealed"), str):
            sealed.append(e)
        elif isinstance(e.get("content"), str):
            files.append({"name": e["name"], "content": e["content"]})
    blobs = await vault.reseal(secrets_key, [e["sealed"] for e in sealed])
    for e, blob in zip(sealed, blobs):
        if blob is None:
            warnings.append(f"{e['name']}: chiave cifrata da un'altra istanza (archivio senza passphrase), "
                            "non ripristinata")
        else:
            files.append({"name": e["name"], "sealed": blob})
    return files, warnings


async def restore(module: str, module_dir: str, secrets_key: Optional[dict]) -> tuple[int, list[str]]:
    """Put back the module's files from an unpacked archive: (files in it,
    warnings). madmind checks every name and value again; a file it refuses
    does not keep the others out."""
    path, copies = os.path.join(module_dir, FILES_JSON), os.path.join(module_dir, "files")
    try:
        if os.path.isfile(path):
            files, warnings = await _from_json(path, secrets_key)
        elif os.path.isdir(copies):
            files, warnings = await from_copies(module, copies)
        else:
            return 0, []
    except (OSError, ValueError, AttributeError, vault.VaultError) as e:
        return 0, [f"file non ripristinati: {e}"]
    if not files:
        return 0, warnings
    try:
        reply = await get_client().call("module_files_write", {"module": module, "files": files}, timeout=180.0)
        return len(files), warnings + list(reply.get("warnings") or [])
    except MadmindError as e:
        if e.code != "invalid":
            return 0, warnings + [f"file non ripristinati: {e}"]
    # one bad entry refuses the whole call: one at a time, the good ones pass
    done = 0
    for f in files:
        try:
            reply = await get_client().call("module_files_write", {"module": module, "files": [f]}, timeout=180.0)
            done += 1
            warnings += list(reply.get("warnings") or [])
        except MadmindError as e:
            warnings.append(f"file ignorato: {e}")
    return done, warnings
