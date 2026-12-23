"""
MADMIN Backup Service — Config Export/Import

Handles:
- Configuration export (JSON-based, cross-version compatible)
- Configuration import with preview
- Remote upload/download (SFTP/FTP)
- Scheduled export via APScheduler

Replaces the old pg_dump approach with declarative JSON export.
Only the certificates and keys of the modules are included as files
(module_files) — everything else is regenerated from DB by post_restore hooks.
"""
import os
import re
import json
import uuid
import shutil
import asyncio
import inspect
import tarfile
from . import module_files, remote
import logging
import importlib.util
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any, Tuple
from pathlib import Path
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, text, delete, update

from config import get_settings, MADMIN_VERSION
from .archive_crypto import (
    PassphraseRequired, WrongPassphrase, UnknownArchiveFormat,
    archive_format, encrypt_file, decrypt_file, is_archive_name,
    PLAIN_SUFFIX, ENCRYPTED_SUFFIX,
)
from core import secrets as data_secrets
from core.madmind.client import MadmindError
from core.timeutil import as_utc, utcnow

logger = logging.getLogger(__name__)

# Backup configuration
BACKUP_DIR = os.environ.get("MADMIN_BACKUP_DIR", "/opt/madmin/backups")
IMPORTS_DIR = os.environ.get("MADMIN_IMPORTS_DIR", "/opt/madmin/data/imports")
MAX_LOCAL_BACKUPS = int(os.environ.get("MADMIN_MAX_BACKUPS", "5"))

settings = get_settings()


def _private_dir(path: str) -> str:
    """
    Create `path` readable by root only. Archives hold password hashes,
    WireGuard private keys, IPsec PSKs and the OpenVPN PKI: with the default
    0755/0644 any local user (www-data included) could read them.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def ensure_backup_dir():
    """Ensure backup directory exists (root only)."""
    return _private_dir(BACKUP_DIR)


def ensure_imports_dir():
    """Ensure imports directory exists (root only)."""
    return _private_dir(IMPORTS_DIR)


# ============== CONFIG EXPORT ==============


def _reserve_export_name() -> Tuple[str, str]:
    """
    A name no other archive uses, and its staging directory.

    The timestamp has one-second resolution: two exports in the same second
    (an export followed by a module deactivation, two clicks) shared the
    staging directory and the archive file, and an encrypted export removed
    the plain archive written just before. mkdir is atomic, so it also
    reserves the name against a concurrent export.
    """
    backup_dir = ensure_backup_dir()
    base = f"madmin-config-{MADMIN_VERSION}-{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    n = 1
    while True:
        name = base if n == 1 else f"{base}-{n}"
        path = os.path.join(backup_dir, name)
        n += 1
        if any(os.path.exists(path + suffix) for suffix in (PLAIN_SUFFIX, ENCRYPTED_SUFFIX)):
            continue
        try:
            os.mkdir(path)
        except FileExistsError:
            continue
        return name, path


async def export_config(session: AsyncSession, passphrase: Optional[str] = None) -> str:
    """
    Export full configuration as a portable tar.gz archive.
    
    Contents:
    - config_manifest.json (version, timestamp, active modules)
    - core/users.json (users + permissions)
    - core/firewall.json (machine firewall rules)  
    - core/settings.json (SystemSettings + SMTP + Backup)
    - modules/{id}/data.json (module DB data)
    - modules/{id}/files.json (its certificates and keys, the private ones sealed)
    
    passphrase: encrypts the archive with this instead of the configured
    backup passphrase (manager backups use the per-instance passphrase agreed at
    enrollment).

    Returns path to created archive.
    """
    export_name, export_path = _reserve_export_name()

    try:
        # --- Config manifest ---
        active_modules = await _get_active_modules(session)
        manifest = {
            "madmin_version": MADMIN_VERSION,
            "timestamp": datetime.now().isoformat(),
            "active_modules": [m["id"] for m in active_modules]
        }
        _write_json(os.path.join(export_path, "config_manifest.json"), manifest)
        
        # --- Core data ---
        core_dir = os.path.join(export_path, "core")
        os.makedirs(core_dir, exist_ok=True)
        
        # Users + permissions
        users_data = await _export_users(session)
        _write_json(os.path.join(core_dir, "users.json"), users_data)
        logger.info(f"Exported {len(users_data)} users")

        # Directories and people (users and modules refer to them by id)
        _write_json(os.path.join(core_dir, "identity.json"), await _export_identity(session))
        
        # Firewall rules
        firewall_data = await _export_firewall_rules(session)
        _write_json(os.path.join(core_dir, "firewall.json"), firewall_data)
        logger.info(f"Exported {len(firewall_data)} firewall rules")
        _write_json(os.path.join(core_dir, "firewall_sections.json"),
                    await _export_forward_sections(session))
        _write_json(os.path.join(core_dir, "firewall_nat_pools.json"),
                    await _export_nat_pools(session))

        # Address objects & groups
        address_data = await _export_address_catalog(session)
        _write_json(os.path.join(core_dir, "addresses.json"), address_data)
        logger.info(
            f"Exported {len(address_data['objects'])} address objects, "
            f"{len(address_data['groups'])} groups"
        )

        # Configuration versions (history, with each state document)
        from core.versions.service import export_history
        _write_json(os.path.join(core_dir, "config_versions.json"), await export_history(session))
        
        # Settings
        settings_data = await _export_settings(session)
        _write_json(os.path.join(core_dir, "settings.json"), settings_data)
        logger.info("Exported system settings")
        
        # --- Module data ---
        modules_dir_path = os.path.join(export_path, "modules")
        os.makedirs(modules_dir_path, exist_ok=True)
        
        for mod_info in active_modules:
            module_id = mod_info["id"]
            module_export_dir = os.path.join(modules_dir_path, module_id)
            os.makedirs(module_export_dir, exist_ok=True)
            
            # Load manifest for config_export settings
            mod_manifest = _load_module_manifest(module_id)
            if not mod_manifest:
                continue
            
            config_export = mod_manifest.get("config_export", {})
            
            # Export DB tables
            tables = config_export.get("tables", [])
            if tables:
                table_data = await _export_module_tables(session, tables)
                _write_json(os.path.join(module_export_dir, "data.json"), table_data)
                total_rows = sum(len(rows) for rows in table_data.values())
                logger.info(f"Exported {total_rows} rows from {len(tables)} tables for {module_id}")
            
            # Certificates and keys outside the database, read by madmind
            if config_export.get("files"):
                try:
                    count = await module_files.export(module_id, module_export_dir)
                    logger.info(f"Exported {count} files of {module_id}")
                except MadmindError as e:
                    logger.error(f"Config export: files of {module_id} not included: {e}")
        
        # madmind's key of the sealed VPN secrets: only inside an encrypted
        # archive, so that a restore on another instance can seal them again
        passphrase = passphrase or await _archive_passphrase(session)
        if passphrase:
            from core import vault
            try:
                _write_json(os.path.join(core_dir, "madmind_secrets.json"), await vault.export_key())
            except vault.VaultError as e:
                logger.warning(f"Config export: madmind key not included ({e}): VPN secrets restore only here")

        # --- Create archive ---
        archive_name = f"{export_name}.tar.gz"
        archive_path = os.path.join(BACKUP_DIR, archive_name)
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(export_path, arcname=export_name)
        os.chmod(archive_path, 0o600)

        if passphrase:
            encrypted_path = archive_path[:-len(PLAIN_SUFFIX)] + ENCRYPTED_SUFFIX
            await asyncio.to_thread(encrypt_file, archive_path, encrypted_path, passphrase)
            os.remove(archive_path)
            archive_path = encrypted_path

        logger.info(f"Config export created: {archive_path}")
        return archive_path
    
    finally:
        # Cleanup temp directory
        shutil.rmtree(export_path, ignore_errors=True)


# ============== CONFIG PREVIEW ==============


async def _archive_passphrase(session: AsyncSession) -> Optional[str]:
    """The configured archive passphrase in clear, or None."""
    from core.settings.models import BackupSettings
    row = (await session.execute(select(BackupSettings).where(BackupSettings.id == 1))).scalar_one_or_none()
    return data_secrets.decrypt_setting(row.encryption_passphrase) if row and row.encryption_passphrase else None


@contextmanager
def _readable_archive(archive_path: str, passphrase: Optional[str]):
    """
    Yield a path to the archive as a plain .tar.gz: the archive itself when it
    is one (any archive from earlier versions), else a decrypted 0600 copy
    that is removed afterwards. Raises PassphraseRequired, WrongPassphrase or
    UnknownArchiveFormat.
    """
    if archive_format(archive_path) == "plain":
        yield archive_path
        return
    if not passphrase:
        raise PassphraseRequired("Archivio cifrato: serve la passphrase")
    plain_path = os.path.join(ensure_backup_dir(), f"_decrypted_{uuid.uuid4().hex}{PLAIN_SUFFIX}")
    try:
        decrypt_file(archive_path, plain_path, passphrase)
        yield plain_path
    finally:
        try:
            os.remove(plain_path)
        except FileNotFoundError:
            pass


def _archive_error(e: Exception) -> dict:
    return {"error": str(e), "passphrase_required": isinstance(e, (PassphraseRequired, WrongPassphrase))}


async def preview_config(archive_path: str, passphrase: Optional[str] = None) -> dict:
    """Preview an archive, decrypting it first when it is encrypted."""
    if not os.path.exists(archive_path):
        return {"error": "File non trovato"}
    try:
        with _readable_archive(archive_path, passphrase) as plain_path:
            result = await _preview_plain_archive(plain_path)
    except (PassphraseRequired, WrongPassphrase, UnknownArchiveFormat) as e:
        return _archive_error(e)
    if "error" not in result:
        result["encrypted"] = archive_format(archive_path) == "encrypted"
    return result


async def _preview_plain_archive(archive_path: str) -> dict:
    """
    Preview contents of a config archive without applying.
    
    Returns structured data divided into sections for the frontend:
    - source_version, timestamp
    - core: users, firewall rules count, settings
    - modules: per-module summary
    """
    if not os.path.exists(archive_path):
        return {"error": "File non trovato"}
    
    try:
        with tarfile.open(archive_path, "r:gz") as tar:
            members = tar.getnames()
            
            # Find root dir
            root_dir = members[0].split("/")[0] if members else ""
            
            # Read config_manifest.json
            manifest_data = _read_json_from_tar(tar, f"{root_dir}/config_manifest.json")
            if not manifest_data:
                return {"error": "Archivio non valido: config_manifest.json mancante"}
            
            result = {
                "source_version": manifest_data.get("madmin_version", "sconosciuta"),
                "timestamp": manifest_data.get("timestamp", ""),
                "current_version": MADMIN_VERSION,
                "core": {},
                "modules": {}
            }
            
            # Core data preview
            users_data = _read_json_from_tar(tar, f"{root_dir}/core/users.json")
            if users_data:
                result["core"]["users"] = [
                    {
                        "username": u.get("username"),
                        "is_superuser": u.get("is_superuser", False),
                        "is_active": u.get("is_active", True)
                    }
                    for u in users_data
                ]
            
            firewall_data = _read_json_from_tar(tar, f"{root_dir}/core/firewall.json")
            result["core"]["firewall_rules"] = len(firewall_data) if firewall_data else 0
            
            settings_data = _read_json_from_tar(tar, f"{root_dir}/core/settings.json")
            if settings_data:
                sys_settings = settings_data.get("system", {})
                result["core"]["settings"] = {
                    "company_name": sys_settings.get("company_name", ""),
                    "primary_color": sys_settings.get("primary_color", "")
                }
            
            # Module data preview
            for module_id in manifest_data.get("active_modules", []):
                mod_data = _read_json_from_tar(tar, f"{root_dir}/modules/{module_id}/data.json")
                if mod_data:
                    mod_summary = {}
                    for table_name, rows in mod_data.items():
                        mod_summary[table_name] = len(rows)
                    result["modules"][module_id] = {
                        "tables": mod_summary,
                        "has_files": any(
                            m.startswith(f"{root_dir}/modules/{module_id}/files/")
                            for m in members
                        )
                    }
            
            return result
    
    except Exception as e:
        logger.error(f"Preview failed: {e}")
        return {"error": f"Errore durante la preview: {str(e)}"}


# ============== CONFIG IMPORT ==============


def _safe_tar_members(tar: tarfile.TarFile, restore_path: str):
    """
    Yield the members of a config archive that may be extracted: regular files
    and directories whose path stays within restore_path.

    Links and special files are dropped: the path check alone let a hardlink
    named inside the tree point at /etc/shadow, and a later regular member with
    the same name was then written through it. An archive written by MADMIN
    only ever contains files and directories.
    """
    abs_restore = os.path.realpath(restore_path)
    for member in tar.getmembers():
        if not (member.isreg() or member.isdir()):
            logger.warning(f"Backup import: membro non regolare ignorato: {member.name}")
            continue
        member_path = os.path.realpath(os.path.join(abs_restore, member.name))
        if not member_path.startswith(abs_restore + os.sep) and member_path != abs_restore:
            logger.warning(f"Backup import: percorso non sicuro ignorato: {member.name}")
            continue
        yield member


async def _refuse_plaintext_downgrade(session: AsyncSession, archive_path: str) -> None:
    """
    Refuse an unencrypted archive when encryption is in force, so a forged plain
    archive cannot be restored in place of an authenticated one (audit lead 10).
    An encrypted archive is authenticated (Fernet); a plain gzip is not, so a
    plain file is accepted ONLY when this instance has no passphrase configured
    AND the file is not named .enc. The passphrase gates the integrity.
    """
    try:
        fmt = archive_format(archive_path)
    except UnknownArchiveFormat:
        return  # handled later by _readable_archive
    if fmt != "plain":
        return
    name = os.path.basename(archive_path)
    if name.endswith(ENCRYPTED_SUFFIX):
        raise WrongPassphrase(
            "L'archivio è nominato cifrato (.enc) ma è in chiaro: rifiutato."
        )
    if await _archive_passphrase(session) is not None:
        raise PassphraseRequired(
            "La cifratura dei backup è attiva: un archivio in chiaro non è accettato."
        )


async def import_config(session: AsyncSession, archive_path: str, passphrase: Optional[str] = None,
                        allow_unencrypted: bool = False) -> dict:
    """Restore an archive, decrypting it first when it is encrypted (see _import_plain_archive).

    allow_unencrypted lets a caller accept a plain archive on purpose (e.g. an
    explicitly confirmed foreign archive); by default a plain archive is refused
    when encryption is configured or the name ends in .enc."""
    if not os.path.exists(archive_path):
        return {"success": False, "errors": ["File non trovato"]}
    from core.events import service as events
    try:
        if not allow_unencrypted:
            await _refuse_plaintext_downgrade(session, archive_path)
        with _readable_archive(archive_path, passphrase) as plain_path:
            result = await _import_plain_archive(session, plain_path)
        name = os.path.basename(archive_path)
        if result.get("success"):
            events.user("backup.restored", f"configuration restored from {name}", obj=name, level="warning",
                        data={"warnings": len(result.get("warnings") or [])})
        else:
            events.user("backup.restore_failed", f"restore from {name} failed", obj=name, level="error",
                        data={"errors": "; ".join(map(str, result.get("errors") or []))})
        return result
    except (PassphraseRequired, WrongPassphrase, UnknownArchiveFormat) as e:
        err = _archive_error(e)
        return {"success": False, "errors": [err["error"]], "passphrase_required": err["passphrase_required"]}


async def _import_plain_archive(session: AsyncSession, archive_path: str) -> dict:
    """
    Import configuration from a config archive.
    
    Steps:
    1. Extract and validate archive
    2. Import core data (users, firewall, settings)
    3. For each module: activate → insert DB data → restore files → post_restore hook
    
    Restoring is all-or-nothing, including the users table — which carries
    hashed_password and is_superuser, so it overwrites the credentials of
    existing accounts and can mint new superusers. That is why backup.restore is
    a root-equivalent permission (see CORE_PERMISSIONS) rather than a routine
    one: granting it is the decision to accept that.

    Returns detailed result dict.
    """
    if not os.path.exists(archive_path):
        return {"success": False, "errors": ["File non trovato"]}
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    restore_path = os.path.join(ensure_backup_dir(), f"import_temp_{timestamp}")
    _private_dir(restore_path)
    
    result = {
        "success": False,
        "users_imported": 0,
        "firewall_rules_imported": 0,
        "settings_restored": False,
        "modules_imported": [],
        "errors": [],
        "warnings": []
    }
    
    try:
        # Extract: only regular files and directories inside restore_path, and
        # the "data" filter on top (no absolute paths, no setuid/setgid bits,
        # no device files, owner not taken from the archive)
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(restore_path, members=_safe_tar_members(tar, restore_path), filter="data")
        
        # Find root dir
        extracted = os.listdir(restore_path)
        if not extracted:
            result["errors"].append("Archivio vuoto")
            return result
        
        root_path = os.path.join(restore_path, extracted[0])
        
        # Read manifest
        manifest_path_file = os.path.join(root_path, "config_manifest.json")
        if not os.path.exists(manifest_path_file):
            result["errors"].append("config_manifest.json mancante")
            return result
        
        with open(manifest_path_file) as f:
            config_manifest = json.load(f)
        
        source_version = config_manifest.get("madmin_version", "sconosciuta")
        if source_version != MADMIN_VERSION:
            result["warnings"].append(
                f"Versione sorgente ({source_version}) diversa da quella corrente ({MADMIN_VERSION})"
            )
        
        # --- Import core ---
        core_path = os.path.join(root_path, "core")
        
        # Users are imported last, after the modules: their permission slugs only
        # exist once the module that declares them has been activated, and
        # _import_users silently drops any slug it cannot find. Nothing between
        # here and there references a user row.
        users_file = os.path.join(core_path, "users.json")

        # Directories and people: modules and users refer to them by id
        identity_file = os.path.join(core_path, "identity.json")
        if os.path.exists(identity_file):
            await _import_identity(session, identity_file)
            await session.commit()
        
        # 2a. Address objects & groups (must precede firewall rules so refs resolve)
        addresses_file = os.path.join(core_path, "addresses.json")
        if os.path.exists(addresses_file):
            addr_counts = await _import_address_catalog(session, addresses_file)
            result["address_objects_imported"] = addr_counts["objects"]
            result["address_groups_imported"] = addr_counts["groups"]
            result["warnings"].extend(addr_counts.get("warnings", []))
            logger.info(
                f"Imported {addr_counts['objects']} address objects, "
                f"{addr_counts['groups']} groups"
            )

        # 2a'. IP pools (rules reference them by name)
        pools_file = os.path.join(core_path, "firewall_nat_pools.json")
        if os.path.exists(pools_file):
            result["warnings"].extend(await _import_nat_pools(session, pools_file))

        # 2b. Firewall rules
        firewall_file = os.path.join(core_path, "firewall.json")
        if os.path.exists(firewall_file):
            count, fw_warnings = await _import_firewall_rules(session, firewall_file, source_version)
            result["firewall_rules_imported"] = count
            result["warnings"].extend(fw_warnings)
            logger.info(f"Imported {count} firewall rules")
            await _import_forward_sections(session, os.path.join(core_path, "firewall_sections.json"))
        
        # 3. Settings
        settings_file = os.path.join(core_path, "settings.json")
        public_download_url_to_restore = None
        if os.path.exists(settings_file):
            public_download_url_to_restore = await _import_settings(session, settings_file)
            result["settings_restored"] = True
            logger.info("Imported settings")

        # Configuration versions: the archive's history (fresh instance only),
        # then the restored state as a version of its own
        from core.versions import service as versions
        versions_file = os.path.join(core_path, "config_versions.json")
        if os.path.exists(versions_file):
            try:
                with open(versions_file) as f:
                    history = json.load(f)
                async with session.begin_nested():
                    imported, v_warnings = await versions.import_history(session, history)
                result["warnings"].extend(v_warnings)
                logger.info(f"Imported {imported} configuration versions")
            except Exception as e:
                logger.error(f"Configuration versions not imported: {e}", exc_info=True)
                result["warnings"].append("Storico versioni di configurazione non importato")

        await session.commit()
        await versions.record_quietly(
            session, "restore", message=f"Ripristino da archivio MADMIN {source_version}"
        )

        # Restore nginx public download block AFTER commit.
        # _get_vpn_ports_in_use may query tables from modules not yet installed; if it
        # swallows a DB error internally, PG's transaction is left in aborted state.
        # We always rollback afterwards to guarantee a clean session before module imports.
        if public_download_url_to_restore:
            try:
                from core.settings.service import network_service
                from core.settings.router import _get_vpn_ports_in_use
                vpn_ports = await _get_vpn_ports_in_use(session)
                await network_service.update_public_download_block(
                    public_download_url_to_restore, extra_reserved_ports=vpn_ports
                )
                logger.info(f"Nginx public download block restored for {public_download_url_to_restore}")
            except Exception as e:
                logger.warning(f"Could not restore nginx public download block: {e}")
            finally:
                # Reset session: _get_vpn_ports_in_use may leave PG in aborted state
                try:
                    await session.rollback()
                except Exception:
                    pass

        # --- Import modules ---
        from core.modules.loader import module_loader
        
        modules_path = os.path.join(root_path, "modules")
        # madmind's key of the archive's sealed secrets (encrypted archives only)
        secrets_key = _read_secrets_key(os.path.join(core_path, "madmind_secrets.json"))
        for module_id in config_manifest.get("active_modules", []):
            module_dir = os.path.join(modules_path, module_id)
            if not os.path.isdir(module_dir):
                result["warnings"].append(f"Dati modulo '{module_id}' non trovati nell'archivio")
                continue
            
            mod_result = {"id": module_id, "tables_imported": 0, "files_restored": False}
            
            try:
                # Activate module if not active (runs migrations + post_install)
                activate_result = await module_loader.activate_module(session, module_id)
                if not activate_result.get("success") and "già attivo" not in activate_result.get("message", ""):
                    result["errors"].append(
                        f"Attivazione modulo '{module_id}' fallita: {activate_result.get('error', '')}"
                    )
                    continue
                
                # Load the (trusted, on-disk) module manifest once: it bounds which
                # tables and files this module may restore and may declare a
                # post_restore hook.
                mod_manifest = _load_module_manifest(module_id)
                config_export = (mod_manifest or {}).get("config_export", {})

                # Import DB data
                data_file = os.path.join(module_dir, "data.json")
                if os.path.exists(data_file):
                    rows, skipped = await _import_module_tables(
                        session, data_file, config_export.get("tables", []),
                        secrets_key=secrets_key, warnings=result["warnings"],
                    )
                    mod_result["tables_imported"] = rows
                    for table_name in skipped:
                        result["warnings"].append(
                            f"Modulo '{module_id}': tabella '{table_name}' non prevista dal modulo, ignorata"
                        )

                # Its certificates and keys: named files, checked by madmind
                files_dir = os.path.join(module_dir, "files")      # archives before 2.37.0
                if config_export.get("files"):
                    count, file_warnings = await module_files.restore(module_id, module_dir, secrets_key)
                    mod_result["files_restored"] = count > 0
                    result["warnings"].extend(f"Modulo '{module_id}': {w}" for w in file_warnings)

                await session.commit()

                # Execute post_restore hook
                if mod_manifest:
                    post_restore = config_export.get("post_restore")
                    if post_restore:
                        module_path = Path(settings.modules_dir) / module_id
                        await _execute_restore_hook(
                            post_restore, module_path, session,
                            files_dir if os.path.isdir(files_dir) else None)
                
                result["modules_imported"].append(mod_result)
                logger.info(f"Imported module: {module_id}")
                
            except Exception as e:
                logger.error(f"Failed to import module {module_id}: {e}", exc_info=True)
                result["errors"].append(f"Errore importazione modulo '{module_id}': {str(e)}")
                # Rollback to recover the session for subsequent modules
                try:
                    await session.rollback()
                except Exception:
                    pass
        
        # Users last — see the note where users_file is resolved
        if os.path.exists(users_file):
            count = await _import_users(session, users_file)
            result["users_imported"] = count
            logger.info(f"Imported {count} users")
            await session.commit()

        result["success"] = len(result["errors"]) == 0
        
        # Schedule auto-restart after successful import
        if result["success"]:
            _schedule_restart()
        
    except Exception as e:
        logger.error(f"Config import failed: {e}", exc_info=True)
        result["errors"].append(f"Errore generale: {str(e)}")
    finally:
        shutil.rmtree(restore_path, ignore_errors=True)
    
    return result


def _schedule_restart():
    """Schedule MADMIN service restart after a short delay (allows HTTP response to complete)."""
    from core.concurrency import spawn_background
    from core.services import service as services
    spawn_background(services.restart_madmin(3), "madmin-restart")


# ============== SCHEDULED BACKUP (uses export_config) ==============


def backup_due(settings, now: datetime) -> bool:
    """
    True when the most recent scheduled slot (today at `time`, or the last
    Sunday for weekly) has passed and no backup ran since. Comparing with
    the persisted last_run_time, not the current minute, means a slot
    missed during a restart or a long-running loop iteration still runs,
    and never twice.
    """
    try:
        hh, mm = (int(x) for x in settings.time.split(":"))
    except (AttributeError, ValueError):
        return False
    slot = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if settings.frequency == "weekly":
        slot -= timedelta(days=(slot.weekday() - 6) % 7)  # back to Sunday
        if slot > now:
            slot -= timedelta(days=7)
    elif settings.frequency == "daily":
        if slot > now:
            slot -= timedelta(days=1)
    else:
        return False
    if settings.last_run_time is None:
        # Never ran: only today's slot, not a catch-up the moment backups are enabled
        return now - slot < timedelta(minutes=5)
    # last_run_time is UTC (naive in rows from 1.x); the schedule is in local time
    return as_utc(settings.last_run_time) < slot.astimezone(timezone.utc)


async def run_backup(session: AsyncSession, upload: bool = True, retention_days: int = 30) -> dict:
    """
    Run a full backup: config export (encrypted when a passphrase is set),
    upload to the configured remote storage, local retention.

    Returns dict with status and details.
    """
    result = {
        "success": False,
        "timestamp": datetime.now().strftime("%Y%m%d_%H%M%S"),
        "archive": None,
        "remote_uploaded": False,
        "errors": []
    }
    
    try:
        # Export config
        archive_path = await export_config(session)
        result["archive"] = archive_path
        
        # Upload to remote if configured
        if upload:
            try:
                await upload_archive(session, archive_path)
                result["remote_uploaded"] = True
            except RemoteNotConfigured:
                pass
            except Exception as e:
                logger.error(f"Remote upload failed: {e}")
                result["errors"].append(f"Upload remoto fallito: {e}")
        
        # Cleanup old exports
        cleanup_old_backups(retention_days)
        
        result["success"] = len(result["errors"]) == 0
    
    except Exception as e:
        logger.error(f"Backup failed: {e}", exc_info=True)
        result["errors"].append(str(e))
    
    return result


# ============== ARCHIVE MANAGEMENT ==============


def create_archive(backup_path: str, archive_name: str) -> Optional[str]:
    """Create tar.gz archive."""
    try:
        archive_path = os.path.join(BACKUP_DIR, archive_name)
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(backup_path, arcname=os.path.basename(backup_path))
        return archive_path
    except Exception as e:
        logger.error(f"Archive creation failed: {e}")
        return None


def cleanup_old_backups(retention_days: int = 30):
    """
    Remove old backups based on retention policy.
    retention_days=0 means keep forever.
    """
    if retention_days <= 0:
        return
    
    backup_dir = ensure_backup_dir()
    now = datetime.now()
    
    for filename in os.listdir(backup_dir):
        if not is_archive_name(filename):
            continue
        
        filepath = os.path.join(backup_dir, filename)
        file_mtime = datetime.fromtimestamp(os.path.getmtime(filepath))
        age_days = (now - file_mtime).days
        
        if age_days > retention_days:
            os.remove(filepath)
            logger.info(f"Cleaned up old backup: {filename} ({age_days} days old)")


def list_local_backups() -> List[dict]:
    """List all local backup archives."""
    backup_dir = ensure_backup_dir()
    backups = []
    
    for filename in sorted(os.listdir(backup_dir), reverse=True):
        if not is_archive_name(filename):
            continue
        
        filepath = os.path.join(backup_dir, filename)
        stat = os.stat(filepath)
        backups.append({
            "filename": filename,
            "size_bytes": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat()
        })
    
    return backups


def list_import_files() -> List[dict]:
    """List tar.gz files available in the imports directory (uploaded via SCP)."""
    imports_dir = ensure_imports_dir()
    files = []
    
    for filename in sorted(os.listdir(imports_dir), reverse=True):
        if not is_archive_name(filename):
            continue
        
        filepath = os.path.join(imports_dir, filename)
        stat = os.stat(filepath)
        files.append({
            "filename": filename,
            "path": filepath,
            "size_bytes": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat()
        })
    
    return files


# ============== REMOTE STORAGE (SFTP/FTPS) ==============
#
# The protocol code is in remote.py (synchronous, with timeouts); these
# wrappers read the target from BackupSettings, pin the SFTP host key on first
# use and run the transfer in a thread, so a slow or silent server never
# blocks the event loop.


class RemoteNotConfigured(Exception):
    pass


async def _remote_target(session: AsyncSession) -> remote.RemoteTarget:
    from core.settings.models import BackupSettings
    row = (await session.execute(select(BackupSettings).where(BackupSettings.id == 1))).scalar_one_or_none()
    if not row or not row.remote_host or not row.remote_user:
        raise RemoteNotConfigured("Archiviazione remota non configurata")
    protocol = "ftps" if row.remote_protocol == "ftp" else row.remote_protocol
    target = remote.RemoteTarget(
        protocol=protocol,
        host=row.remote_host,
        port=row.remote_port or (22 if protocol == "sftp" else 21),
        username=row.remote_user,
        password=data_secrets.decrypt_setting(row.remote_password) or "",
        path=row.remote_path or "/",
        host_key=row.remote_host_key,
    )
    if protocol == "sftp" and not row.remote_host_key:
        # Trust on first use: pin the key the server presents now; any later
        # change is refused until an administrator forgets the pinned key
        target.host_key = await asyncio.to_thread(remote.fetch_host_key, target.host, target.port)
        row.remote_host_key = target.host_key
        session.add(row)
        await session.commit()
        logger.warning(f"SFTP host key of {target.host}:{target.port} pinned: {target.host_key}")
    return target


async def upload_archive(session: AsyncSession, archive_path: str) -> None:
    target = await _remote_target(session)
    await asyncio.to_thread(remote.upload, target, archive_path)


async def list_remote_backups(session: AsyncSession) -> List[dict]:
    target = await _remote_target(session)
    return await asyncio.to_thread(remote.list_archives, target)


async def download_remote_backup(session: AsyncSession, filename: str) -> str:
    target = await _remote_target(session)
    local_path = os.path.join(ensure_backup_dir(), filename)
    await asyncio.to_thread(remote.download, target, filename, local_path)
    os.chmod(local_path, 0o600)
    logger.info(f"Downloaded remote backup: {filename}")
    return local_path


async def delete_remote_backup(session: AsyncSession, filename: str) -> None:
    target = await _remote_target(session)
    await asyncio.to_thread(remote.delete, target, filename)
    logger.info(f"Deleted remote backup: {filename}")


async def cleanup_remote_backups(session: AsyncSession, retention_days: int) -> int:
    """Remove remote archives older than the retention policy (0 = keep forever)."""
    if retention_days <= 0:
        return 0
    deleted = 0
    now = datetime.now()
    for f in await list_remote_backups(session):
        if not f.get("mtime"):
            continue
        if (now - datetime.fromisoformat(f["mtime"])).days > retention_days:
            try:
                await delete_remote_backup(session, f["filename"])
                deleted += 1
            except Exception as e:
                logger.warning(f"Remote cleanup: {f['filename']} not deleted: {e}")
    return deleted


# ============== INTERNAL HELPERS ==============


def _write_json(path: str, data: Any):
    """Write data as JSON to file."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str, ensure_ascii=False)


def _read_json_from_tar(tar: tarfile.TarFile, member_name: str) -> Any:
    """Read a JSON file from a tar archive."""
    try:
        member = tar.getmember(member_name)
        f = tar.extractfile(member)
        if f:
            return json.loads(f.read().decode("utf-8"))
    except (KeyError, json.JSONDecodeError):
        pass
    return None


def _load_module_manifest(module_id: str) -> Optional[dict]:
    """Load a module's manifest.json as dict."""
    manifest_path = Path(settings.modules_dir) / module_id / "manifest.json"
    if not manifest_path.exists():
        return None
    try:
        with open(manifest_path) as f:
            return json.load(f)
    except Exception:
        return None


async def _get_active_modules(session: AsyncSession) -> List[dict]:
    """Get list of active modules from DB."""
    from core.modules.models import InstalledModule
    
    result = await session.execute(
        select(InstalledModule).where(InstalledModule.enabled == True)
    )
    modules = result.scalars().all()
    return [{"id": m.id, "name": m.name, "version": m.version} for m in modules]


# --- Export helpers ---


async def _export_users(session: AsyncSession) -> List[dict]:
    """Export all users with their permissions."""
    from core.auth.models import User, UserPermission
    
    # Temporary manager support accounts are bound to a live manager session: a
    # restore must never bring one back
    result = await session.execute(select(User).where(User.is_manager_support == False))  # noqa: E712
    users = result.scalars().all()
    
    users_data = []
    for user in users:
        # Get permission slugs
        perms_result = await session.execute(
            select(UserPermission.permission_slug).where(UserPermission.user_id == user.id)
        )
        permission_slugs = [row[0] for row in perms_result.all()]
        
        users_data.append({
            "username": user.username,
            "email": user.email,
            "hashed_password": user.hashed_password,
            "is_active": user.is_active,
            "is_superuser": user.is_superuser,
            "is_protected": user.is_protected,
            "totp_secret": user.totp_secret,
            "totp_enabled": user.totp_enabled,
            "totp_enforced": user.totp_enforced,
            "totp_locked": user.totp_locked,
            "backup_codes": user.backup_codes,
            "must_change_password": user.must_change_password,
            "password_expires_at": user.password_expires_at.isoformat() if user.password_expires_at else None,
            "preferences": user.preferences,
            "identity_account_id": str(user.identity_account_id) if user.identity_account_id else None,
            "permissions": permission_slugs
        })
    
    return users_data


async def _export_identity(session: AsyncSession) -> dict:
    """Directories and people. The service account's password travels as it is
    stored, encrypted with this installation's SECRET_KEY: elsewhere it is
    typed again, like the SMTP one."""
    from core.identity.models import AccessMember, AccessProfile, IdentityAccount, IdentityProvider
    profiles = (await session.execute(select(AccessProfile))).scalars().all()
    members = (await session.execute(select(AccessMember))).scalars().all()
    providers = (await session.execute(select(IdentityProvider))).scalars().all()
    accounts = (await session.execute(select(IdentityAccount))).scalars().all()
    return {
        "providers": [p.model_dump(mode="json", exclude={"last_ok", "last_error", "lapsed"}) for p in providers],
        "accounts": [a.model_dump(mode="json", exclude={"password_ok_at", "last_check", "close_pending"})
                     for a in accounts],
        "profiles": [p.model_dump(mode="json", exclude={"last_sync", "last_error"}) for p in profiles],
        "members": [m.model_dump(mode="json") for m in members],
    }


async def _import_identity(session: AsyncSession, identity_file: str) -> None:
    """Replace directories and people with the archive's, same ids: users and
    module rows refer to them."""
    from core.identity.models import AccessMember, AccessProfile, IdentityAccount, IdentityLogin, IdentityProvider

    with open(identity_file) as f:
        data = json.load(f)
    await session.execute(delete(IdentityLogin))
    await session.execute(delete(AccessMember))
    await session.execute(delete(AccessProfile))
    await session.execute(delete(IdentityAccount))
    await session.execute(delete(IdentityProvider))
    now = utcnow()
    for row in data.get("providers", []):
        # valid until the first check says otherwise, within the grace period
        session.add(IdentityProvider(**_identity_row(IdentityProvider, row), last_ok=now))
    await session.flush()
    for row in data.get("accounts", []):
        session.add(IdentityAccount(**_identity_row(IdentityAccount, row)))
    for row in data.get("profiles", []):
        session.add(AccessProfile(**_identity_row(AccessProfile, row)))
    await session.flush()
    for row in data.get("members", []):
        session.add(AccessMember(**_identity_row(AccessMember, row)))
    await session.flush()


def _identity_row(model, row: dict) -> dict:
    """The archive's row with the types of the table (known columns only)."""
    from pydantic import TypeAdapter
    return {key: TypeAdapter(model.model_fields[key].annotation).validate_python(value)
            for key, value in row.items() if key in model.model_fields}


async def _export_firewall_rules(session: AsyncSession) -> List[dict]:
    """Export machine firewall rules, including address-object/group references
    (serialized by name so they survive id changes on restore).

    Every column the engine reads at apply time must appear here: a field missing
    from this dict is silently lost on restore (_import_firewall_rules builds the
    model straight from these keys, so an absent key falls back to the column
    default). That is why policy_nat/hairpin and the DNAT object target are
    listed explicitly — without them a restored install loses its outbound NAT
    and its object-targeted port forwards without a single error.

    The DNAT object target is exported by NAME, not by id: address objects are
    recreated on import and get fresh uuids (see _import_address_catalog), so a
    raw to_destination_object_id would restore as a dangling reference. Same
    reasoning as source_refs/destination_refs below.
    """
    from core.firewall.models import (
        MachineFirewallRule, FirewallRuleAddress, AddressObject, AddressGroup,
    )
    from core.firewall.router import _dnat_obj_names_map, _pool_names_map

    from core.firewall.orchestrator import RULE_ORDER
    result = await session.execute(
        select(MachineFirewallRule).order_by(MachineFirewallRule.chain, *RULE_ORDER)
    )
    rules = result.scalars().all()

    # {rule_id: object_name} — same helper the API listing uses to label a
    # rule's object-based DNAT target, so export and UI never disagree.
    dnat_obj_names = await _dnat_obj_names_map(session, rules)
    pool_names = await _pool_names_map(session)

    ra_res = await session.execute(
        select(FirewallRuleAddress).order_by(FirewallRuleAddress.order)
    )
    ras = ra_res.scalars().all()
    obj_ids = {r.object_id for r in ras if r.object_id}
    grp_ids = {r.group_id for r in ras if r.group_id}
    obj_name, grp_name = {}, {}
    if obj_ids:
        ores = await session.execute(select(AddressObject).where(AddressObject.id.in_(obj_ids)))
        obj_name = {o.id: o.name for o in ores.scalars().all()}
    if grp_ids:
        gres = await session.execute(select(AddressGroup).where(AddressGroup.id.in_(grp_ids)))
        grp_name = {g.id: g.name for g in gres.scalars().all()}
    refs_by: dict = {}
    for r in ras:
        if r.object_id in obj_name:
            item = {"kind": "object", "name": obj_name[r.object_id]}
        elif r.group_id in grp_name:
            item = {"kind": "group", "name": grp_name[r.group_id]}
        else:
            continue
        refs_by.setdefault((r.rule_id, r.direction), []).append(item)

    return [
        {
            "chain": r.chain,
            "action": r.action,
            "protocol": r.protocol,
            "source": r.source,
            "destination": r.destination,
            "port": r.port,
            "in_interface": r.in_interface,
            "out_interface": r.out_interface,
            "state": r.state,
            "limit_rate": r.limit_rate,
            "limit_burst": r.limit_burst,
            "to_destination": r.to_destination,
            "to_destination_port": r.to_destination_port,
            # By name (see docstring) — resolved back to an id on import.
            "to_destination_object": dnat_obj_names.get(r.id),
            "to_source": r.to_source,
            # IP pool by name, like the DNAT object target
            "nat_pool": pool_names.get(r.nat_pool_id),
            "to_ports": r.to_ports,
            "log_prefix": r.log_prefix,
            "log_level": r.log_level,
            "reject_with": r.reject_with,
            "comment": r.comment,
            "table_name": r.table_name,
            "order": r.order,
            "enabled": r.enabled,
            "policy_nat": r.policy_nat,
            "hairpin": r.hairpin,
            "log_blocked": r.log_blocked,
            "log_traffic": r.log_traffic,
            "log_traffic_until": r.log_traffic_until.isoformat() if r.log_traffic_until else None,
            "source_refs": refs_by.get((r.id, "source"), []),
            "destination_refs": refs_by.get((r.id, "destination"), []),
        }
        for r in rules
    ]


async def _export_address_catalog(session: AsyncSession) -> dict:
    """Export address objects and groups (with object members, by name)."""
    from core.firewall.models import AddressObject, AddressGroup, AddressGroupMember

    ores = await session.execute(select(AddressObject).order_by(AddressObject.name))
    objects = [
        {"name": o.name, "type": o.type, "value": o.value,
         "description": o.description, "enabled": o.enabled}
        for o in ores.scalars().all()
    ]

    gres = await session.execute(select(AddressGroup).order_by(AddressGroup.name))
    group_rows = gres.scalars().all()
    mres = await session.execute(select(AddressGroupMember))
    members = mres.scalars().all()
    m_obj_ids = {m.member_object_id for m in members if m.member_object_id}
    m_obj_name = {}
    if m_obj_ids:
        o2 = await session.execute(select(AddressObject).where(AddressObject.id.in_(m_obj_ids)))
        m_obj_name = {o.id: o.name for o in o2.scalars().all()}
    members_by_group: dict = {}
    for m in members:
        if m.member_object_id in m_obj_name:
            members_by_group.setdefault(m.group_id, []).append(
                {"kind": "object", "name": m_obj_name[m.member_object_id]})
    groups = [
        {"name": g.name, "description": g.description, "enabled": g.enabled,
         "members": members_by_group.get(g.id, [])}
        for g in group_rows
    ]
    return {"objects": objects, "groups": groups}


async def _export_settings(session: AsyncSession) -> dict:
    """Export all singleton settings tables."""
    from core.settings.models import SystemSettings, SMTPSettings, BackupSettings
    
    result = {}
    
    # SystemSettings
    sys = await session.execute(select(SystemSettings).where(SystemSettings.id == 1))
    sys_row = sys.scalar_one_or_none()
    if sys_row:
        result["system"] = {
            "company_name": sys_row.company_name,
            "primary_color": sys_row.primary_color,
            "logo_url": sys_row.logo_url,
            "favicon_url": sys_row.favicon_url,
            "support_url": sys_row.support_url
        }
    
    # SMTPSettings
    smtp = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    smtp_row = smtp.scalar_one_or_none()
    if smtp_row:
        # Stored encrypted already (core.secrets): exported as the same token
        smtp_password_enc = data_secrets.encrypt_setting(smtp_row.smtp_password) or None
        result["smtp"] = {
            "smtp_host": smtp_row.smtp_host,
            "smtp_port": smtp_row.smtp_port,
            "smtp_encryption": smtp_row.smtp_encryption,
            "smtp_username": smtp_row.smtp_username,
            "smtp_password_enc": smtp_password_enc,
            "sender_email": smtp_row.sender_email,
            "sender_name": smtp_row.sender_name,
            "public_download_url": smtp_row.public_download_url
        }

    # BackupSettings
    bk = await session.execute(select(BackupSettings).where(BackupSettings.id == 1))
    bk_row = bk.scalar_one_or_none()
    if bk_row:
        remote_password_enc = data_secrets.encrypt_setting(bk_row.remote_password) or None
        result["backup"] = {
            "enabled": bk_row.enabled,
            "frequency": bk_row.frequency,
            "time": bk_row.time,
            "remote_protocol": bk_row.remote_protocol,
            "remote_host": bk_row.remote_host,
            "remote_port": bk_row.remote_port,
            "remote_user": bk_row.remote_user,
            "remote_password_enc": remote_password_enc,
            "remote_path": bk_row.remote_path,
            "retention_days": bk_row.retention_days
        }
    
    return result


async def _export_module_tables(session: AsyncSession, tables: List[str]) -> dict:
    """Export module DB tables as dicts. Uses raw SQL to be schema-agnostic."""
    result = {}
    
    for table_name in tables:
        try:
            rows = await session.execute(text(f'SELECT * FROM "{table_name}"'))
            columns = rows.keys()
            data = [dict(zip(columns, row)) for row in rows.fetchall()]
            result[table_name] = data
        except Exception as e:
            logger.warning(f"Failed to export table {table_name}: {e}")
            result[table_name] = []
    
    return result


# --- Import helpers ---


def _resolve_totp_fields(u_data: dict) -> tuple:
    """
    Resolve TOTP fields from backup data.

    Attempts to decrypt the stored totp_secret with the current SECRET_KEY.
    If decryption fails (backup from a different instance with a different key),
    2FA is cleared so the user is not locked out — they will need to reconfigure it.

    Returns (totp_secret, totp_enabled, totp_locked, backup_codes).
    """
    from core.auth.service import decrypt_totp_secret

    totp_secret = u_data.get("totp_secret")
    totp_enabled = u_data.get("totp_enabled", False)
    totp_locked = u_data.get("totp_locked", False)
    backup_codes = u_data.get("backup_codes")

    if totp_secret and totp_enabled:
        try:
            decrypt_totp_secret(totp_secret)
        except Exception:
            # SECRET_KEY mismatch — clear 2FA so the user can log in and reconfigure
            logger.warning(
                "TOTP secret for user '%s' cannot be decrypted with the current SECRET_KEY "
                "(backup from a different instance). 2FA has been disabled for this user.",
                u_data.get("username", "?"),
            )
            totp_secret = None
            totp_enabled = False
            totp_locked = False
            backup_codes = None

    return totp_secret, totp_enabled, totp_locked, backup_codes


def _parse_dt(value):
    """Read back an ISO timestamp written by the export (None-safe)."""
    if not value:
        return None
    try:
        return as_utc(datetime.fromisoformat(value))
    except (TypeError, ValueError):
        return None


def _uuid(value):
    return uuid.UUID(value) if value else None


async def _free_directory_people(session: AsyncSession, users_data: list) -> None:
    """A person of the directory has one panel user. Where the archive gives
    them another than now, the present one lets go first (and cannot sign in,
    unless the archive says otherwise): both at once would stop the restore."""
    from core.auth.models import User
    from core.auth.service import revoke_sessions
    owner = {_uuid(u["identity_account_id"]): u["username"] for u in users_data if u.get("identity_account_id")}
    if not owner:
        return
    for user in (await session.execute(select(User).where(User.identity_account_id.in_(list(owner))))).scalars().all():
        if owner[user.identity_account_id] != user.username:
            logger.warning(f"user {user.username} disabled: in the archive that person is "
                           f"{owner[user.identity_account_id]}")
            user.identity_account_id, user.is_active = None, False
            revoke_sessions(user)
            session.add(user)
    await session.flush()


async def _import_users(session: AsyncSession, users_file: str) -> int:
    """Import users from JSON. Creates if new, updates if existing (by username)."""
    from core.auth.models import User, UserPermission, Permission

    with open(users_file) as f:
        users_data = json.load(f)

    await _free_directory_people(session, users_data)
    count = 0
    for u_data in users_data:
        totp_secret, totp_enabled, totp_locked, backup_codes = _resolve_totp_fields(u_data)

        # Check if user exists
        result = await session.execute(
            select(User).where(User.username == u_data["username"])
        )
        existing = result.scalar_one_or_none()

        if existing:
            # Update existing user (preserve ID)
            existing.email = u_data.get("email") or existing.email
            existing.hashed_password = u_data.get("hashed_password", existing.hashed_password)
            # With the hash: a user is local or of the directory as in the archive
            existing.identity_account_id = _uuid(u_data.get("identity_account_id"))
            existing.is_active = u_data.get("is_active", existing.is_active)
            existing.is_superuser = u_data.get("is_superuser", existing.is_superuser)
            existing.is_protected = u_data.get("is_protected", existing.is_protected)
            existing.totp_secret = totp_secret or existing.totp_secret
            existing.totp_enabled = totp_enabled
            existing.totp_enforced = u_data.get("totp_enforced", existing.totp_enforced)
            existing.totp_locked = totp_locked
            existing.backup_codes = backup_codes or existing.backup_codes
            existing.must_change_password = u_data.get(
                "must_change_password", existing.must_change_password)
            existing.password_expires_at = _parse_dt(
                u_data.get("password_expires_at")) or existing.password_expires_at
            existing.preferences = u_data.get("preferences", existing.preferences)
            user_id = existing.id
        else:
            # Create new user
            new_user = User(
                username=u_data["username"],
                email=u_data.get("email"),
                hashed_password=u_data.get("hashed_password", ""),
                identity_account_id=_uuid(u_data.get("identity_account_id")),
                is_active=u_data.get("is_active", True),
                is_superuser=u_data.get("is_superuser", False),
                is_protected=u_data.get("is_protected", False),
                totp_secret=totp_secret,
                totp_enabled=totp_enabled,
                totp_enforced=u_data.get("totp_enforced", False),
                totp_locked=totp_locked,
                backup_codes=backup_codes,
                must_change_password=u_data.get("must_change_password", False),
                password_expires_at=_parse_dt(u_data.get("password_expires_at")),
                preferences=u_data.get("preferences", "{}")
            )
            session.add(new_user)
            await session.flush()
            user_id = new_user.id
        
        # Assign permissions (only those that exist in current system)
        for perm_slug in u_data.get("permissions", []):
            perm_exists = await session.execute(
                select(Permission).where(Permission.slug == perm_slug)
            )
            if perm_exists.scalar_one_or_none():
                # Check if assignment already exists
                existing_up = await session.execute(
                    select(UserPermission).where(
                        UserPermission.user_id == user_id,
                        UserPermission.permission_slug == perm_slug
                    )
                )
                if not existing_up.scalar_one_or_none():
                    session.add(UserPermission(user_id=user_id, permission_slug=perm_slug))
        
        count += 1
    
    return count


async def _import_address_catalog(session: AsyncSession, addresses_file: Optional[str] = None,
                                  data: Optional[dict] = None) -> dict:
    """Import address objects and groups, replacing the existing catalog.

    Must run BEFORE _import_firewall_rules so rule references resolve by name.
    Reuses the firewall core helpers (ref_key generation + value validation) so
    the import path stays in sync with the live CRUD path and never duplicates
    that logic. Objects whose value fails validation are skipped with a warning,
    keeping the import resilient.
    """
    from fastapi import HTTPException
    from core.firewall.models import (
        AddressObject, AddressGroup, AddressGroupMember, FirewallRuleAddress,
        MachineFirewallRule,
    )
    from core.firewall.router import _unique_ref_key, _validate_object_value

    if data is None:
        with open(addresses_file) as f:
            data = json.load(f)

    warnings: List[str] = []

    # Replace catalog (rule refs + members first due to FKs).
    # machine_firewall_rule.to_destination_object_id is a second FK into this
    # catalog, and the rules themselves are only wiped later, in phase 2b — so
    # clear it here or delete(AddressObject) raises ForeignKeyViolationError for
    # any DNAT with an object target. Nulling it loses nothing: either 2b
    # replaces those rules outright, or firewall.json is absent from the archive
    # and the target would point at a just-deleted object anyway.
    await session.execute(delete(FirewallRuleAddress))
    await session.execute(update(MachineFirewallRule).values(to_destination_object_id=None))
    await session.execute(delete(AddressGroupMember))
    await session.execute(delete(AddressGroup))
    await session.execute(delete(AddressObject))
    await session.flush()

    obj_by_name = {}
    for o in data.get("objects", []):
        try:
            value = _validate_object_value(o["type"], o["value"])
        except HTTPException as e:
            warnings.append(f"Address object '{o.get('name')}' saltato: {e.detail}")
            continue
        ref_key = await _unique_ref_key(session, AddressObject)
        obj = AddressObject(
            ref_key=ref_key, name=o["name"], type=o["type"], value=value,
            description=o.get("description"), enabled=o.get("enabled", True),
        )
        session.add(obj)
        await session.flush()
        obj_by_name[obj.name] = obj

    for g in data.get("groups", []):
        ref_key = await _unique_ref_key(session, AddressGroup)
        grp = AddressGroup(
            ref_key=ref_key, name=g["name"], description=g.get("description"),
            enabled=g.get("enabled", True),
        )
        session.add(grp)
        await session.flush()
        for m in g.get("members", []):
            if m.get("kind") == "object" and m.get("name") in obj_by_name:
                session.add(AddressGroupMember(
                    group_id=grp.id, member_object_id=obj_by_name[m["name"]].id))
    await session.flush()
    return {
        "objects": len(obj_by_name),
        "groups": len(data.get("groups", [])),
        "warnings": warnings,
    }


def _is_legacy_forward_catchall(rule_dict: dict) -> bool:
    """
    The unscoped FORWARD DROP that older releases seeded as an ordinary rule
    (defaults.py, before apply_rules owned an implicit deny). apply_rules now
    appends the DNAT FORWARD companions after every user rule, so restored
    as-is it would sit above them and kill every port forward. New installs
    never create it: it only arrives through an archive of an older system.
    """
    if (rule_dict.get("table_name") or "filter") != "filter":
        return False
    if rule_dict.get("chain") != "FORWARD" or rule_dict.get("action") != "DROP":
        return False
    if not rule_dict.get("enabled", True) or (rule_dict.get("comment") or ""):
        return False
    match_fields = ("protocol", "source", "destination", "port", "in_interface",
                    "out_interface", "state", "source_refs", "destination_refs")
    return not any(rule_dict.get(f) for f in match_fields)


async def _export_forward_sections(session: AsyncSession) -> List[dict]:
    """Order of the filter/FORWARD interface-pair groups ("" = any)."""
    from core.firewall.models import ForwardSection
    rows = (await session.execute(select(ForwardSection).order_by(ForwardSection.position))).scalars().all()
    return [{"in_interface": r.in_interface, "out_interface": r.out_interface} for r in rows]


async def _export_nat_pools(session: AsyncSession) -> List[dict]:
    """IP pools, referenced by name from the rules (firewall.json "nat_pool")."""
    from core.firewall.models import NatPool
    rows = (await session.execute(select(NatPool).order_by(NatPool.name))).scalars().all()
    return [{"name": p.name, "type": p.type, "value": p.value, "arp_reply": p.arp_reply,
             "description": p.description} for p in rows]


async def _import_nat_pools(session: AsyncSession, pools_file: Optional[str] = None,
                           data: Optional[list] = None) -> List[str]:
    """Replace the IP pools with the archive's. Invalid entries are skipped with a warning."""
    from core.firewall import natpool
    from core.firewall.models import NatPool, NatPoolCreate, MachineFirewallRule

    if data is None:
        with open(pools_file) as f:
            data = json.load(f)
    warnings: List[str] = []
    await session.execute(update(MachineFirewallRule).values(nat_pool_id=None))
    await session.execute(delete(NatPool))
    await session.flush()
    seen = set()
    for item in data if isinstance(data, list) else []:
        try:
            pool = NatPoolCreate.model_validate(item)
            natpool.parse_pool(pool.type, pool.value)
        except ValueError as e:   # pydantic ValidationError included
            warnings.append(f"IP pool '{item.get('name') if isinstance(item, dict) else item}' saltato: {e}")
            continue
        if pool.name in seen:
            continue
        seen.add(pool.name)
        session.add(NatPool(**pool.model_dump()))
    await session.flush()
    return warnings


async def _import_forward_sections(session: AsyncSession, sections_file: Optional[str] = None,
                                   data: Optional[list] = None) -> None:
    """
    Replace the group order with the archive's. Archives without it (older
    versions) leave the table empty: the next apply seeds it from the order of
    each pair's first rule, the order those systems evaluated groups in.
    Pairs without rules are dropped by that apply.
    """
    from core.firewall.models import ForwardSection
    await session.execute(delete(ForwardSection))
    if data is None:
        if not sections_file or not os.path.exists(sections_file):
            return
        with open(sections_file) as f:
            data = json.load(f)
    seen = set()
    for item in data if isinstance(data, list) else []:
        key = (str(item.get("in_interface") or ""), str(item.get("out_interface") or ""))
        if key in seen or any(len(k) > 20 for k in key):
            continue
        seen.add(key)
        session.add(ForwardSection(in_interface=key[0], out_interface=key[1], position=len(seen) - 1))
    await session.flush()


async def _import_firewall_rules(session: AsyncSession, firewall_file: Optional[str] = None,
                                 source_version: str = "", data: Optional[list] = None) -> tuple:
    """Import firewall rules. Replaces all existing rules and their address refs.

    Resolves source_refs/destination_refs (by name) against the already-imported
    address catalog by reusing the firewall core helper _resolve_imported_refs,
    so the by-name remapping (and its tolerant skip-when-missing behaviour) is
    not duplicated here. Returns (count, warnings).
    """
    from core.firewall.models import (
        MachineFirewallRule, FirewallRuleAddress, RuleCounter, AddressObject, NatPool,
    )
    from core.firewall.router import _resolve_imported_refs, _IN_IFACE_VALID, _OUT_IFACE_VALID

    if data is None:
        with open(firewall_file) as f:
            rules_data = json.load(f)
    else:
        rules_data = data

    # Delete existing rules + their refs. RuleCounter holds a plain FK to
    # machine_firewall_rule with no DB-level cascade (models.RuleCounter), so it
    # must go first or the delete below raises ForeignKeyViolationError — the
    # counters exist on any real install as soon as traffic hits a rule. Same
    # FK-safe order orchestrator.delete_all_rules() uses, the rules locked first.
    from core.firewall.orchestrator import firewall_orchestrator
    await firewall_orchestrator.lock_rules(session)
    await session.execute(delete(FirewallRuleAddress))
    await session.execute(delete(RuleCounter))
    await session.execute(delete(MachineFirewallRule))
    await session.flush()

    warnings: List[str] = []
    count = 0
    # (table, chain) -> [(archive order, file index, rule)]: renumbered below
    placed: Dict[tuple, list] = {}
    # to_destination_object is exported by name and is not a model column — it is
    # resolved to to_destination_object_id below, after the address catalog import.
    exclude_fields = {
        "id", "created_at", "updated_at",
        "source_refs", "destination_refs", "to_destination_object", "nat_pool", "nat_pool_id", "traffic_id",
    }

    for idx, rule_dict in enumerate(rules_data):
        clean_data = {k: v for k, v in rule_dict.items() if k not in exclude_fields}
        if _is_legacy_forward_catchall(rule_dict):
            # Disabled rather than dropped: it stays visible in the Standard view.
            # The implicit deny (MADMIN_IMPLICIT_DENY, last) denies the same traffic.
            clean_data["enabled"] = False
            clean_data["comment"] = "Catch-all legacy — sostituito dal nega implicito"
            warnings.append(
                f"Regola #{idx + 1}: DROP generico su FORWARD di una versione precedente "
                f"disattivato (lo sostituisce il nega implicito, e bloccava i port forward)."
            )
        # Older versions accepted -i in POSTROUTING/OUTPUT and -o in
        # PREROUTING/INPUT: netfilter has no such match there, and one such
        # line makes the atomic restore reject the whole ruleset.
        for field, flag, valid in (("in_interface", "-i", _IN_IFACE_VALID),
                                   ("out_interface", "-o", _OUT_IFACE_VALID)):
            if clean_data.get(field) and clean_data.get("chain") not in valid:
                warnings.append(
                    f"Regola #{idx + 1}: interfaccia {flag} {clean_data[field]} rimossa, "
                    f"non è valida nella catena {clean_data.get('chain')}."
                )
                clean_data[field] = None
        # the traffic log end is a time (ISO in the archive); a bad one or one
        # without the log is dropped, one already past is turned off by the
        # traffic expiry loop within a minute
        until = clean_data.pop("log_traffic_until", None)
        if until and clean_data.get("log_traffic"):
            try:
                end = datetime.fromisoformat(str(until))
                clean_data["log_traffic_until"] = end if end.tzinfo else end.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        rule = MachineFirewallRule(**clean_data)

        # Re-point an object-based DNAT target at the freshly imported object of
        # the same name (_import_address_catalog ran first, in phase 2a). An
        # unresolvable name leaves the target null, which makes apply_rules skip
        # the rule entirely while it still shows in the UI — warn, or the dead
        # port forward is invisible.
        obj_name = rule_dict.get("to_destination_object")
        if obj_name:
            obj = (await session.execute(
                select(AddressObject).where(AddressObject.name == obj_name)
            )).scalar_one_or_none()
            if obj:
                rule.to_destination_object_id = obj.id
            else:
                warnings.append(
                    f"Regola #{idx + 1}: oggetto di destinazione DNAT '{obj_name}' non trovato — "
                    f"il port forward resta senza destinazione interna."
                )

        pool_name = rule_dict.get("nat_pool")
        if pool_name:
            pool = (await session.execute(
                select(NatPool).where(NatPool.name == pool_name)
            )).scalar_one_or_none()
            if pool:
                rule.nat_pool_id = pool.id
            else:
                warnings.append(
                    f"Regola #{idx + 1}: IP pool '{pool_name}' non trovato — "
                    f"la policy usa l'IP dell'interfaccia, una regola SNAT resta inattiva."
                )

        session.add(rule)
        await session.flush()
        try:
            archived_order = int(rule_dict.get("order") or 0)
        except (TypeError, ValueError):
            archived_order = 0
        placed.setdefault((rule.table_name, rule.chain), []).append((archived_order, idx, rule))
        for direction in ("source", "destination"):
            resolved = await _resolve_imported_refs(
                session, rule_dict.get(f"{direction}_refs"),
                warnings, f"Regola #{idx + 1} ({direction})",
            )
            # Fail closed: a rule exported scoped by address objects has its
            # literal source/destination nulled. If every ref is unresolved on
            # this system, keeping the rule enabled would widen it to "any".
            # Disable it (it stays visible) instead of silently opening it.
            if rule_dict.get(f"{direction}_refs") and not resolved and not getattr(rule, direction, None):
                rule.enabled = False
                warnings.append(
                    f"Regola #{idx + 1}: tutti i riferimenti di {direction} non risolti; "
                    f"regola disattivata per non allargare la policy a 'any'."
                )
            for i, ref in enumerate(resolved):
                if ref.get("object_id"):
                    session.add(FirewallRuleAddress(
                        rule_id=rule.id, direction=direction,
                        object_id=uuid.UUID(ref["object_id"]), order=i))
                elif ref.get("group_id"):
                    session.add(FirewallRuleAddress(
                        rule_id=rule.id, direction=direction,
                        group_id=uuid.UUID(ref["group_id"]), order=i))
        count += 1

    # Archives from before 2.4.0 carry written addresses: they become objects
    await session.flush()
    from core.firewall.literals import convert_all
    converted = await convert_all(session)
    if converted:
        warnings.append(
            f"{converted} regole avevano sorgente/destinazione scritte: ora usano oggetti indirizzo."
        )

    # Contiguous positions per chain, in the archive's order (file order breaks
    # ties): an archive can carry duplicate or sparse values, and every reorder
    # and evaluation-order query expects 0..n-1 without ties.
    for items in placed.values():
        items.sort(key=lambda it: (it[0], it[1]))
        for i, (_, _, rule) in enumerate(items):
            rule.order = i
    await session.flush()

    # Archives from before 2.7.0: retired chains, INPUT loopback / final DROP
    from core.firewall.surface import before_surface, normalize
    warnings.extend(await normalize(session, legacy_input=before_surface(source_version)))

    return count, warnings


async def _import_settings(session: AsyncSession, settings_file: str) -> Optional[str]:
    """Import settings. Merges with existing singletons.
    Returns public_download_url if present (caller must restore nginx block after commit)."""
    from core.settings.models import SystemSettings, SMTPSettings, BackupSettings

    with open(settings_file) as f:
        data = json.load(f)

    public_download_url: Optional[str] = None
    
    if "system" in data:
        sys_result = await session.execute(select(SystemSettings).where(SystemSettings.id == 1))
        sys_row = sys_result.scalar_one_or_none()
        _SYSTEM_ALLOWLIST = {"company_name", "primary_color", "logo_url", "favicon_url", "support_url"}
        _URL_FIELDS = {"logo_url", "favicon_url", "support_url"}
        if sys_row:
            for k, v in data["system"].items():
                if k not in _SYSTEM_ALLOWLIST or v is None:
                    continue
                if k in _URL_FIELDS:
                    _v = str(v)
                    if _v.startswith("//") or not _v.startswith(("http://", "https://", "/")):
                        logger.warning(f"Import: URL non sicuro ignorato per {k}: {v}")
                        continue
                if k == "primary_color" and not re.match(r'^#(?:[0-9a-fA-F]{3}){1,2}$', str(v)):
                    logger.warning(f"Import: primary_color non valido ignorato: {v}")
                    continue
                setattr(sys_row, k, v)
        else:
            safe_system = {k: v for k, v in data["system"].items() if k in _SYSTEM_ALLOWLIST}
            session.add(SystemSettings(id=1, **safe_system))
    
    if "smtp" in data:
        smtp_data = dict(data["smtp"])
        # Migrate renamed field from older backups
        if "public_url" in smtp_data:
            smtp_data.setdefault("public_download_url", smtp_data.pop("public_url"))

        # Decrypt password if present; skip silently on SECRET_KEY mismatch
        if smtp_data.get("smtp_password_enc"):
            try:
                # Re-encrypted under this instance's data key for storage
                smtp_data["smtp_password"] = data_secrets.encrypt(
                    data_secrets.decrypt(smtp_data["smtp_password_enc"])
                )
            except Exception:
                logger.warning("Import: smtp_password non decifrata (SECRET_KEY diversa), campo azzerato")
        smtp_data.pop("smtp_password_enc", None)

        smtp_result = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
        smtp_row = smtp_result.scalar_one_or_none()
        if smtp_row:
            for k, v in smtp_data.items():
                if hasattr(smtp_row, k) and v is not None:
                    setattr(smtp_row, k, v)
        else:
            clean = {k: v for k, v in smtp_data.items() if hasattr(SMTPSettings, k)}
            session.add(SMTPSettings(id=1, **clean))

        # Store URL so caller can restore nginx block AFTER commit (outside this transaction)
        public_download_url = smtp_data.get("public_download_url") or None

    if "backup" in data:
        bk_data = dict(data["backup"])

        # Decrypt password if present; skip silently on SECRET_KEY mismatch
        if bk_data.get("remote_password_enc"):
            try:
                bk_data["remote_password"] = data_secrets.encrypt(
                    data_secrets.decrypt(bk_data["remote_password_enc"])
                )
            except Exception:
                logger.warning("Import: remote_password non decifrata (SECRET_KEY diversa), campo azzerato")
        bk_data.pop("remote_password_enc", None)
        # Plain FTP is no longer supported: the same server over FTPS
        if bk_data.get("remote_protocol") == "ftp":
            bk_data["remote_protocol"] = "ftps"
            logger.warning("Import: remote backup protocol FTP converted to FTPS")

        bk_result = await session.execute(select(BackupSettings).where(BackupSettings.id == 1))
        bk_row = bk_result.scalar_one_or_none()
        if bk_row:
            for k, v in bk_data.items():
                if hasattr(bk_row, k) and v is not None:
                    setattr(bk_row, k, v)
        else:
            session.add(BackupSettings(id=1, **bk_data))

    return public_download_url


_SEALED_BLOB = re.compile(r"mms1\.[0-9a-f]{16}\.[a-z_]+\.[A-Za-z0-9_-]+")


def _read_secrets_key(path: str) -> Optional[dict]:
    """{key_id, key} of the instance that made the archive, or None."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    key_id, key = data.get("key_id"), data.get("key")
    if not (isinstance(key_id, str) and re.fullmatch(r"[0-9a-f]{16}", key_id)
            and isinstance(key, str) and 0 < len(key) <= 128):
        return None
    return {"key_id": key_id, "key": key}


async def _reseal_secrets(tables_data: dict, secrets_key: Optional[dict]) -> Optional[int]:
    """Sealed secrets of the rows (whole values or inside a text, such as an
    OpenVPN profile) brought under the local madmind key: kept when already,
    sealed again with the archive's key, emptied when neither opens them.
    Returns how many were emptied; None when madmind did not answer (the rows
    keep the blobs: a later restore can still read them)."""
    from core import vault

    blobs = sorted({b for rows in tables_data.values() for row in rows if isinstance(row, dict)
                    for v in row.values() if isinstance(v, str) and "mms1." in v
                    for b in _SEALED_BLOB.findall(v)})
    if not blobs:
        return 0
    try:
        new = await vault.reseal(secrets_key, blobs)
    except vault.VaultError as e:
        logger.error(f"Backup import: sealed secrets not checked by madmind: {e}")
        return None
    mapping = dict(zip(blobs, new))
    for rows in tables_data.values():
        for row in rows:
            if not isinstance(row, dict):
                continue
            for k, v in row.items():
                if isinstance(v, str) and "mms1." in v:
                    row[k] = _SEALED_BLOB.sub(lambda m: mapping.get(m.group(0)) or "", v)
    return sum(1 for v in new if v is None)


async def _import_module_tables(session: AsyncSession, data_file: str, allowed_tables: List[str],
                                secrets_key: Optional[dict] = None, warnings: Optional[list] = None):
    """Import module DB tables from JSON. Uses raw SQL INSERT for schema flexibility.

    Handles foreign key ordering: deletes children first, inserts parents first.

    Only the tables the module's manifest exports (config_export.tables) are
    touched: the archive names the tables, and without this check a crafted
    data.json could empty any table (audit_log, user…). Others are skipped.

    Returns (rows imported, names of the tables skipped).
    """
    with open(data_file) as f:
        tables_data = json.load(f)

    if not tables_data:
        return 0, []

    total_rows = 0
    skipped = [t for t in tables_data if t not in allowed_tables]
    for table_name in skipped:
        logger.warning(f"Backup import: tabella non prevista dal modulo ignorata: {table_name}")
    table_names = [t for t in tables_data if t in allowed_tables]

    # VPN secrets sealed by another instance's madmind (2.26.0)
    dropped = await _reseal_secrets({t: tables_data[t] for t in table_names}, secrets_key)
    if warnings is not None:
        if dropped is None:
            warnings.append("madmind non raggiungibile: segreti VPN non verificati, le VPN interessate "
                            "potrebbero non partire")
        elif dropped:
            warnings.append(f"{dropped} segreti VPN cifrati da un'altra istanza non ripristinabili (archivio "
                            "senza passphrase): le VPN interessate vanno riconfigurate (chiavi, PSK, profili)")
    
    # Sort tables by FK dependencies using SQLAlchemy metadata reflection
    sorted_tables = await _get_sorted_tables(session, table_names)
    
    # Delete in reverse order (children first, parents last); first of all what
    # the archive does not hold but points at these rows (traffic statistics,
    # download links): it would keep them from being replaced
    extra = await _dependent_tables(session, sorted_tables)
    for table_name in list(reversed(await _get_sorted_tables(session, extra))) + list(reversed(sorted_tables)):
        try:
            _validate_sql_identifier(table_name, "table name")
            await session.execute(text(f'DELETE FROM "{table_name}"'))
            logger.info(f"Cleared table: {table_name}")
        except Exception as e:
            logger.error(f"Failed to clear table {table_name}: {e}")
            raise
    
    # Insert in order (parents first, children last)
    for table_name in sorted_tables:
        rows = tables_data.get(table_name, [])
        if not rows:
            continue
        
        _validate_sql_identifier(table_name, "table name")

        # Live schema (source of truth post-migration). Used to tolerate schema
        # drift between the backup and the current version: drop columns that no
        # longer exist, and backfill NOT NULL columns the backup predates.
        live_cols = await _get_table_columns(session, table_name)

        for row in rows:
            processed_row = {
                k: _convert_value(v) for k, v in row.items()
                if not live_cols or k in live_cols
            }

            # Backfill NOT NULL columns missing from this (older) backup row.
            if live_cols:
                for col_name, meta in live_cols.items():
                    if col_name in processed_row:
                        continue
                    if meta["nullable"] or meta["has_default"]:
                        continue  # DB sets NULL or its own default
                    ok, value = _model_default(table_name, col_name)
                    if not ok:
                        ok, value = _default_for_type(meta["data_type"])
                    if not ok:
                        logger.warning(
                            f"Cannot backfill NOT NULL column '{col_name}' on "
                            f"'{table_name}' (unmapped type '{meta['data_type']}'); "
                            f"leaving to DB — insert may fail"
                        )
                        continue
                    processed_row[col_name] = value
                    logger.info(
                        f"Backfilled NOT NULL column '{col_name}' on "
                        f"'{table_name}' with type-default {value!r}"
                    )

            columns = list(processed_row.keys())
            for col in columns:
                _validate_sql_identifier(col, "column name")
            placeholders = [f":{col}" for col in columns]
            col_list = ", ".join(f'"{c}"' for c in columns)
            sql = f'INSERT INTO "{table_name}" ({col_list}) VALUES ({", ".join(placeholders)})'
            
            try:
                await session.execute(text(sql), processed_row)
                total_rows += 1
            except Exception as e:
                # Not the row itself: it can hold private keys and PSKs, and the
                # journal is readable from the panel with logs.view
                logger.error(f"Failed to insert row in {table_name}: {e}")
                raise

    logger.info(f"Module tables imported: {total_rows} rows across {len(sorted_tables)} tables")
    return total_rows, skipped


async def _get_table_columns(session: AsyncSession, table_name: str) -> dict:
    """Introspect the live schema of a table via information_schema.

    Returns {col_name: {"nullable": bool, "data_type": str, "has_default": bool}}.
    Returns {} if the table has no columns (e.g. not found), in which case the
    caller falls back to the legacy behavior of inserting the row as-is.
    """
    _validate_sql_identifier(table_name, "table name")
    result = await session.execute(text("""
        SELECT column_name, is_nullable, data_type, column_default
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = :table_name
    """), {"table_name": table_name})

    columns = {}
    for row in result:
        col_name, is_nullable, data_type, column_default = row
        columns[col_name] = {
            "nullable": is_nullable == "YES",
            "data_type": data_type,
            "has_default": column_default is not None,
        }
    return columns


def _model_default(table_name: str, column_name: str):
    """Return (ok, value) — the default the SQLModel column declares, if any.

    information_schema only reports server-side defaults, while MADMIN's models
    declare theirs in Python (`Field(default=...)`). Without this, a column added
    after an old backup was taken is backfilled with a bare type default: an
    empty string where the model says "ACCEPT" or "trap", which then produces
    silently broken firewall rules and swanctl directives instead of a visible error.

    Callable defaults (uuid4, utcnow) are left to _default_for_type, which
    generates a fresh value of the right shape.
    """
    from sqlmodel import SQLModel

    table = SQLModel.metadata.tables.get(table_name)
    if table is None or column_name not in table.columns:
        return False, None

    default = table.columns[column_name].default
    if default is None or not getattr(default, "is_scalar", False):
        return False, None
    return True, default.arg


def _default_for_type(data_type: str):
    """Return (ok, value) — a sensible default for a NOT NULL column of the given
    information_schema data_type, used to backfill columns absent from old backups.

    Returns (False, None) for unmapped types so the caller can warn and skip.
    """
    dt = (data_type or "").lower()
    if dt == "boolean":
        return True, False
    if dt in ("integer", "bigint", "smallint", "numeric", "double precision", "real"):
        return True, 0
    if dt in ("character varying", "text", "character", "char"):
        return True, ""
    if dt in ("json", "jsonb"):
        return True, "{}"
    if dt.startswith("timestamp") or dt == "date":
        return True, utcnow()
    if dt == "uuid":
        return True, str(uuid.uuid4())
    return False, None


# Regex for datetime strings: "2026-03-01 14:52:36.077484" or "2026-03-01T14:52:36.077484"
_DATETIME_RE = re.compile(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}')
_SAFE_IDENTIFIER_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*$')


def _validate_sql_identifier(name: str, kind: str = "identifier") -> str:
    """Raise ValueError if name is not a safe SQL identifier (letters, digits, underscore only)."""
    if not _SAFE_IDENTIFIER_RE.match(name):
        raise ValueError(f"Invalid SQL {kind}: {name!r}")
    return name


def _convert_value(v):
    """Convert a JSON value to a Python type suitable for asyncpg binding.
    
    Handles:
    - list/dict → json.dumps() for JSON/JSONB columns
    - datetime strings → datetime objects for TIMESTAMP columns
    - everything else passes through
    """
    if v is None:
        return v
    if isinstance(v, (list, dict)):
        return json.dumps(v)
    if isinstance(v, str) and _DATETIME_RE.match(v):
        try:
            # Handle both "2026-03-01 14:52:36" and "2026-03-01T14:52:36" formats
            # Archives from 1.x carry naive UTC: timestamptz columns need it aware
            return as_utc(datetime.fromisoformat(v.replace(" ", "T")))
        except (ValueError, TypeError):
            return v
    return v


async def _dependent_tables(session: AsyncSession, table_names: list) -> list:
    """The other tables with a foreign key, direct or not, on these."""
    rows = await session.execute(text("""
        SELECT DISTINCT child.relname, parent.relname
        FROM pg_constraint c
        JOIN pg_class child ON child.oid = c.conrelid
        JOIN pg_class parent ON parent.oid = c.confrelid
        WHERE c.contype = 'f' AND child.relnamespace = 'public'::regnamespace
    """))
    children: Dict[str, set] = {}
    for child, parent in rows:
        children.setdefault(parent, set()).add(child)
    found, todo = [], list(table_names)
    while todo:
        for child in sorted(children.get(todo.pop(), ())):
            if child not in found and child not in table_names:
                found.append(child)
                todo.append(child)
    return found


async def _get_sorted_tables(session: AsyncSession, table_names: list) -> list:
    """Sort table names by FK dependencies (parents before children).
    
    Uses information_schema to discover FK relationships.
    Tables with no FK on others come first.
    """
    if len(table_names) <= 1:
        return table_names
    
    # Get FK relationships between our tables
    deps = {t: set() for t in table_names}
    
    try:
        # Query FK constraints from the database
        for table_name in table_names:
            result = await session.execute(text("""
                SELECT ccu.table_name AS referenced_table
                FROM information_schema.table_constraints AS tc
                JOIN information_schema.constraint_column_usage AS ccu
                    ON tc.constraint_name = ccu.constraint_name
                WHERE tc.constraint_type = 'FOREIGN KEY'
                    AND tc.table_name = :table_name
                    AND ccu.table_name != :table_name
            """), {"table_name": table_name})
            
            for row in result:
                referenced = row[0]
                if referenced in deps:
                    deps[table_name].add(referenced)  # table_name depends on referenced
    except Exception as e:
        logger.warning(f"Could not determine FK ordering, using original order: {e}")
        return table_names
    
    # Topological sort (Kahn's algorithm)
    sorted_list = []
    no_deps = [t for t in table_names if not deps[t]]
    
    while no_deps:
        table = no_deps.pop(0)
        sorted_list.append(table)
        for t in table_names:
            if table in deps.get(t, set()):
                deps[t].discard(table)
                if not deps[t]:
                    no_deps.append(t)
    
    # Add any remaining (circular deps or unresolved)
    for t in table_names:
        if t not in sorted_list:
            sorted_list.append(t)
    
    logger.info(f"Table import order: {sorted_list}")
    return sorted_list


async def _execute_restore_hook(hook_path: str, module_path: Path, session: AsyncSession,
                                files_dir: Optional[str] = None):
    """Execute a module's post_restore hook. One that takes `files_dir` gets
    the copies of files an archive from before 2.37.0 holds (or None)."""
    full_path = module_path / hook_path
    
    if not full_path.exists():
        logger.warning(f"Post-restore hook not found: {full_path}")
        return
    
    try:
        spec = importlib.util.spec_from_file_location("hook_post_restore", full_path)
        if spec and spec.loader:
            hook_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(hook_module)
            
            if hasattr(hook_module, "run"):
                if "files_dir" in inspect.signature(hook_module.run).parameters:
                    result = hook_module.run(session, files_dir=files_dir)
                else:
                    result = hook_module.run(session)
                if asyncio.iscoroutine(result):
                    await result
                logger.info(f"Executed post_restore hook: {full_path}")
    except Exception as e:
        logger.error(f"Post-restore hook failed: {e}", exc_info=True)
