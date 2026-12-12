"""
Configuration backups kept by the manager.

The archive goes only to the manager this instance is enrolled with, over the
same mutual-TLS identity as the reports: the manager cannot name another
destination. It is encrypted with the per-instance passphrase agreed at
enrollment (archive_crypto), so the manager can restore it on a reinstalled
instance as well.

The manager never restores: it is an archive. The instance's administrators
list its backups there and restore one from here (router.py, the CLI
`python -m core.manager restore`): the archive comes from the manager (which
serves only this instance's backups) and goes through the normal
import_config, restart included.
"""
import asyncio
import hashlib
import os
import re
import uuid

import httpx

from core.concurrency import resource_lock

from . import identity as ident, protocol
from .commands import CommandContext, CommandError, NoArgs, command

_TIMEOUT = httpx.Timeout(600.0, connect=15.0)
_CHUNK = 1024 * 1024


def _identity():
    from .client import manager_agent
    # The CLI (python -m core.manager restore) has no running agent
    identity = manager_agent.identity or ident.load_identity()
    if identity is None or identity.revoked:
        raise CommandError("istanza non registrata", protocol.ERR_PRECONDITION)
    if not identity.backup_passphrase:
        raise CommandError("passphrase di backup assente: ripetere l'enrollment", protocol.ERR_PRECONDITION)
    return identity


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _upload(identity, path: str, digest: str, cmd_id: str) -> dict:
    with httpx.Client(verify=identity.ssl_context(), timeout=_TIMEOUT) as client, open(path, "rb") as f:
        r = client.post(
            f"{identity.manager_url}/agent/backups",
            content=f,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Content-SHA256": digest,
                "X-Command-Id": cmd_id,
                "X-Archive-Name": os.path.basename(path),
            },
        )
    if r.status_code != 200:
        raise CommandError(f"upload rifiutato dal manager (HTTP {r.status_code})")
    return r.json()


def _download(identity, backup_id: str, dest: str) -> None:
    h = hashlib.sha256()
    with httpx.Client(verify=identity.ssl_context(), timeout=_TIMEOUT) as client:
        with client.stream("GET", f"{identity.manager_url}/agent/backups/{backup_id}") as r:
            if r.status_code != 200:
                raise CommandError(f"download rifiutato dal manager (HTTP {r.status_code})")
            expected = r.headers.get("X-Content-SHA256", "")
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                for chunk in r.iter_bytes(_CHUNK):
                    h.update(chunk)
                    f.write(chunk)
    if not expected or h.hexdigest() != expected:
        raise CommandError("archivio scaricato corrotto (sha256 non corrispondente)")


@command(protocol.CMD_BACKUP_RUN, NoArgs, timeout=1800, progress=True)
async def _backup_run(args: NoArgs, ctx: CommandContext) -> dict:
    from core.backup.service import export_config
    from core.database import async_session_maker

    identity = _identity()
    async with resource_lock("manager-backup"):
        ctx.report("export")
        async with async_session_maker() as session:
            path = await export_config(session, passphrase=identity.backup_passphrase)
        try:
            digest = await asyncio.to_thread(_sha256, path)
            size = os.path.getsize(path)
            ctx.report("upload", message=f"{size} byte")
            stored = await asyncio.to_thread(_upload, identity, path, digest, ctx.cmd_id)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
    return {"backup_id": stored.get("backup_id"), "size": size, "sha256": digest}


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _list(identity) -> list:
    with httpx.Client(verify=identity.ssl_context(), timeout=httpx.Timeout(30.0, connect=15.0)) as client:
        r = client.get(f"{identity.manager_url}/agent/backups")
    if r.status_code != 200:
        raise CommandError(f"elenco rifiutato dal manager (HTTP {r.status_code})")
    try:
        rows = r.json()
    except ValueError:
        raise CommandError("risposta del manager non valida")
    out = []
    for b in rows[:1000] if isinstance(rows, list) else []:
        if not isinstance(b, dict) or not isinstance(b.get("id"), str) or not _UUID.match(b["id"]):
            continue
        size = b.get("size")
        out.append({"id": b["id"], "created_at": str(b.get("created_at", ""))[:40],
                    "size": size if isinstance(size, int) and not isinstance(size, bool) else None,
                    "origin": str(b.get("origin", ""))[:40], "label": str(b.get("label", ""))[:200]})
    return out


async def remote_backups() -> list:
    """This instance's backups on its manager, newest first."""
    identity = _identity()
    rows = await asyncio.to_thread(_list, identity)
    return sorted(rows, key=lambda b: b["created_at"], reverse=True)


async def restore(backup_id: str, actor: str) -> dict:
    """Restores one of this instance's backups from the manager; MADMIN
    restarts afterwards (import_config). Raises CommandError."""
    from core.backup.service import ensure_imports_dir, import_config
    from core.database import async_session_maker
    from core.events import service as events

    if not _UUID.match(backup_id or ""):
        raise CommandError("backup non valido", protocol.ERR_INVALID_ARGS)
    identity = _identity()
    async with resource_lock("manager-backup"):
        dest = os.path.join(ensure_imports_dir(), f"manager-{uuid.uuid4().hex}.tar.gz.enc")
        try:
            await asyncio.to_thread(_download, identity, backup_id, dest)
            events.user("manager.backup_restore", f"configuration restored from the manager's backup {backup_id}",
                        level="warning", actor=actor, obj=backup_id)
            async with async_session_maker() as session:
                result = await import_config(session, dest, identity.backup_passphrase)
        finally:
            try:
                os.remove(dest)
            except OSError:
                pass
    if not result.get("success"):
        raise CommandError("; ".join(str(e) for e in result.get("errors", [])[:5]) or "ripristino fallito")
    return {
        "users_imported": result.get("users_imported"),
        "warnings": [str(w) for w in result.get("warnings", [])[:10]],
        "restart": True,
    }
