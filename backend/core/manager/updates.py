"""
Release index: what the repository of this instance offers, checked here.

The repository is the manager this instance is enrolled with (GET
/agent/index.json and /agent/index.json.sig, mutual TLS) or, for an instance
that left it keeping the updates (repo.json, kind "manager"), the old
manager's /repo/ (the CA pinned at enrollment, repo_identity.pem as client
certificate). A standalone instance may choose one itself (repo.json, kind
"custom": an https:// URL with the same layout as /repo/, its CA optional,
and what to do in the background: off | notify | security_auto). Without any
there is no repository.

The index is signed offline with the release keys (scripts/sign-index.sh). It
is believed only when one of the keys root installed (KEY_DIRS, the updater's)
verifies its signature: never because of the server that sent it. No API adds
a key. madmin-update checks it again, as root, before it installs a release
from a repository (serial never lower than the last accepted one, the
release's size and sha256 before the archive is opened, withdrawn and
candidate releases refused).

The last good index is cached in DATA_DIR/manager/index.json (+ .sig); one
with a lower serial than the cached one is ignored, so a repository cannot
roll it back. GET /api/manager/updates summarises it for this installation:
supported until, newer releases, the vulnerabilities they fix.

The repository certificate of a disconnected instance (90 days) is renewed
here, through POST /repo/renew, when less than RENEW_BEFORE is left.
"""
import asyncio
import glob
import logging
import os
import random
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from config import MADMIN_VERSION, build_info

from . import identity as ident, protocol

logger = logging.getLogger("madmin.manager.updates")

KEY_DIRS = ("/opt/madmin/updater/keys", "/etc/madmin/release-keys.d")
CHANNEL_FILE = "/etc/madmin/channel"
SIG_MAX = protocol.SIG_MAX
CHECK_INTERVAL = 6 * 3600
RETRY_INTERVAL = 3600
RENEW_BEFORE = timedelta(days=30)

_status: dict = {"checked_at": None, "error": None}


class RepositoryError(Exception):
    pass


def channel() -> str:
    """candidate only when root wrote it (setup-madmin.sh --channel)."""
    try:
        with open(CHANNEL_FILE) as f:
            return "candidate" if f.read().strip() == "candidate" else "stable"
    except OSError:
        return "stable"


def _trusted_keys() -> list[tuple]:
    """[(name, algorithm, key id, key)] of the release keys root installed
    (Ed25519, ML-DSA): protocol.check_signatures."""
    keys = []
    for d in KEY_DIRS:
        for path in sorted(glob.glob(os.path.join(d, "*.pem"))):
            try:
                with open(path, "rb") as f:
                    key = serialization.load_pem_public_key(f.read())
            except (OSError, ValueError, TypeError) as e:
                logger.warning("release key %s not readable: %s", path, e)
                continue
            der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            alg = protocol.key_algorithm(der)
            if alg is None:
                logger.warning("release key %s: not Ed25519 or ML-DSA, ignored", path)
                continue
            keys.append((os.path.basename(path), alg, protocol.key_id(der), key))
    return keys


def _verifier(raw: bytes):
    def verify(key, alg: str, sig: bytes) -> bool:
        try:
            key.verify(sig, raw)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
    return verify


def verify(raw: bytes, sig: bytes) -> dict:
    """The index, when the trusted release keys signed it (one signature per
    algorithm of the installed keys; with _signed_by)."""
    keys = _trusted_keys()
    if not keys:
        raise protocol.ReleaseIndexError("nessuna chiave di release installata")
    try:
        signers = protocol.check_signatures(sig, keys, _verifier(raw))
    except protocol.SignatureError as e:
        raise protocol.ReleaseIndexError(f"indice non firmato dalle chiavi di release fidate: {e}")
    index = protocol.parse_index(raw)
    index["_signed_by"] = "+".join(signers)
    return index


def source() -> Optional[dict]:
    """Where this instance takes releases from: {kind, url, ssl[, check]} or None."""
    try:
        identity = ident.load_identity()
    except ident.ManagerIdentityError:
        identity = None
    if identity is not None and not identity.revoked:
        return {"kind": "manager", "url": f"{identity.manager_url}/agent", "ssl": identity.ssl_context}
    repo = ident.load_repo()
    if repo is not None:
        return {"kind": "repo", "url": f"{repo['url'].rstrip('/')}/repo", "ssl": ident.repo_ssl_context}
    if identity is None:
        custom = ident.load_custom_repo()
        if custom is not None:
            return {"kind": "custom", "url": custom["url"], "ssl": ident.custom_repo_ssl_context,
                    "check": custom["check"]}
    return None


def custom_check() -> Optional[str]:
    """The standalone's choice for its custom repository, None for any other source."""
    src = source()
    return src["check"] if src is not None and src["kind"] == "custom" else None


def forced(src: Optional[dict] = None) -> bool:
    """Security and end-of-support updates are not the customer's choice:
    every instance with a manager (enrolled or kept as repository)."""
    src = source() if src is None else src
    return src is not None and src["kind"] != "custom"


async def _get(client: httpx.AsyncClient, url: str, limit: int) -> Optional[bytes]:
    """The body (at most limit bytes), None on 404."""
    async with client.stream("GET", url) as r:
        if r.status_code == 404:
            return None
        if r.status_code == 403:
            raise RepositoryError("accesso al repository rifiutato (403): per un'istanza indipendente "
                                  "il repository deve essere pubblico")
        if r.status_code != 200:
            raise RepositoryError(f"repository: HTTP {r.status_code}")
        body = bytearray()
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > limit:
                raise RepositoryError("repository: risposta troppo grande")
        return bytes(body)


async def fetch(src: dict, ssl_ctx=None) -> Optional[tuple[bytes, bytes]]:
    """(index.json, index.json.sig) from the repository; None when it has no index."""
    async with httpx.AsyncClient(verify=ssl_ctx or src["ssl"](), timeout=30, follow_redirects=False) as client:
        raw = await _get(client, f"{src['url']}/index.json", protocol.INDEX_MAX)
        if raw is None:
            return None
        sig = await _get(client, f"{src['url']}/index.json.sig", SIG_MAX)
    if sig is None:
        raise RepositoryError("repository: indice senza firma")
    return raw, sig


def cached() -> Optional[dict]:
    raw, sig = ident.read_file("index.json"), ident.read_file("index.json.sig")
    if raw is None or sig is None:
        return None
    try:
        return verify(raw, sig)
    except protocol.ReleaseIndexError as e:
        logger.warning("cached release index not valid: %s", e)
        return None


def save(raw: bytes, sig: bytes, index: dict) -> bool:
    """Cache a verified index unless it is older than the cached one."""
    old = cached()
    if old is not None and index["serial"] < old["serial"]:
        raise RepositoryError(f"indice con serial {index['serial']} più vecchio di quello noto ({old['serial']})")
    if old is not None and index["serial"] == old["serial"]:
        return False
    ident.write_private("index.json", raw)
    ident.write_private("index.json.sig", sig)
    return True


async def refresh() -> dict:
    """Fetch, check and cache the repository's index; returns the summary."""
    src = source()
    _status["checked_at"] = datetime.now(timezone.utc).isoformat()
    try:
        if src is None:
            _status["error"] = None
            return summary()
        got = await fetch(src)
        if got is None:
            _status["error"] = "il repository non pubblica un indice delle release"
            return summary()
        index = verify(*got)
        if save(*got, index):
            logger.info("release index %d (signed by %s) from %s", index["serial"], index["_signed_by"], src["url"])
        _status["error"] = None
    except (RepositoryError, protocol.ReleaseIndexError, ident.ManagerIdentityError) as e:
        _status["error"] = str(e)
    except httpx.HTTPError as e:
        _status["error"] = f"repository non raggiungibile: {e.__class__.__name__}"
    return summary()


def _vkey(version: str) -> tuple:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def summary(index: Optional[dict] = None) -> dict:
    """What GET /api/manager/updates shows."""
    index = index if index is not None else cached()
    src = source()
    release_id = build_info().get("release_id") or ""
    out: dict = {
        "version": MADMIN_VERSION, "release_id": release_id, "channel": channel(),
        "source": {"kind": src["kind"], "url": src["url"], "check": src.get("check")} if src else None,
        "checked_at": _status["checked_at"], "error": _status["error"],
        "index": None, "current": None, "newer": [], "security": "none", "fixes": [],
        "eol_days": None, "eol_warn": False,
    }
    if index is None:
        return out
    now = time.time()
    out["index"] = {"serial": index["serial"], "issued_at": index["issued_at"], "expires": index["expires"],
                    "expired": protocol.index_expired(index, now), "signed_by": index.get("_signed_by")}
    entry = protocol.index_entry(index, release_id)
    if entry is not None:
        out["current"] = {k: entry[k] for k in ("channel", "security", "supported_until", "withdrawn")}
        out["eol_days"] = int((protocol.iso_time(entry["supported_until"]) - now) // 86400)
        out["eol_warn"] = out["eol_days"] <= protocol.EOL_WARN_DAYS
    allowed = ("stable", "candidate") if out["channel"] == "candidate" else ("stable",)
    mine = _vkey(MADMIN_VERSION)
    newer = [e for e in index["releases"]
             if not e["withdrawn"] and e["channel"] in allowed and _vkey(e["version"]) > mine]
    newer.sort(key=lambda e: _vkey(e["version"]), reverse=True)
    out["newer"] = [{k: e[k] for k in ("release_id", "version", "channel", "security", "published_at",
                                        "supported_until", "file_size", "fixes")} for e in newer]
    levels = [e["security"] for e in newer]
    for level in reversed(protocol.SECURITY_LEVELS):
        if level in levels:
            out["security"] = level
            break
    seen: dict = {}
    for e in newer:
        for fix in e["fixes"]:
            seen.setdefault(fix["id"], {**fix, "release_id": e["release_id"]})
    out["fixes"] = list(seen.values())
    return out


async def renew_repo_cert() -> bool:
    """Renew the repository certificate when less than RENEW_BEFORE is left."""
    repo = ident.load_repo()
    pem = ident.read_file("repo_identity.pem")
    ca = ident.read_file("ca.pem")
    if repo is None or pem is None or ca is None:
        return False
    if ident.cert_validity(pem)[1] - datetime.now(timezone.utc) > RENEW_BEFORE:
        return False
    key_pem, csr_pem = ident.new_key_and_csr()
    async with httpx.AsyncClient(verify=ident.repo_ssl_context(), timeout=30) as client:
        r = await client.post(f"{repo['url'].rstrip('/')}/repo/renew", json={"csr": csr_pem.decode()})
    if r.status_code != 200:
        raise RepositoryError(f"rinnovo del certificato del repository rifiutato (HTTP {r.status_code})")
    cert_pem = str(r.json().get("cert_pem", "")).encode()
    ident.check_issued_cert(cert_pem, key_pem, ca)
    ident.save_repo_cert(cert_pem, key_pem)
    logger.info("repository certificate renewed")
    return True


async def run() -> None:
    """Background task: check the repository every CHECK_INTERVAL (jittered)."""
    await asyncio.sleep(random.uniform(30, 300))
    while True:
        delay = CHECK_INTERVAL
        try:
            try:
                await renew_repo_cert()
            except (RepositoryError, ident.ManagerIdentityError, httpx.HTTPError, ValueError) as e:
                logger.warning("repository certificate not renewed: %s", e)
            # check "off": the customer checks from the page only
            if custom_check() != "off":
                await refresh()
                if _status["error"]:
                    logger.warning("release index not updated: %s", _status["error"])
                    delay = RETRY_INTERVAL
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("release index check failed")
            delay = RETRY_INTERVAL
        await asyncio.sleep(delay * random.uniform(0.8, 1.2))


async def fetch_for_install(dest_dir: str) -> bool:
    """The repository's index next to a release about to be installed
    (DATA_DIR/downloads), for madmin-update --index. False: no index there."""
    src = source()
    if src is None:
        return False
    got = await fetch(src)
    if got is None:
        return False
    index = verify(*got)
    save(*got, index)
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    for name, data in (("index.json", got[0]), ("index.json.sig", got[1])):
        fd = os.open(os.path.join(dest_dir, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return True


def remove_installed_index(dest_dir: str) -> None:
    for name in ("index.json", "index.json.sig"):
        try:
            os.unlink(os.path.join(dest_dir, name))
        except FileNotFoundError:
            pass
