"""
MADMIN Settings Router

API endpoints for system settings management.
"""
import logging
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.secrets import encrypt_setting, decrypt_setting
from core.database import get_session
from core.auth.dependencies import require_all_permissions, require_permission
from core.auth.dependencies import get_current_user
from core.auth.models import User
from .models import (
    SystemSettings, SystemSettingsUpdate, SystemSettingsResponse,
    SMTPSettings, SMTPSettingsUpdate, SMTPSettingsResponse,
    BackupSettings, BackupSettingsUpdate, BackupSettingsResponse,
    SyslogSettings, SyslogSettingsUpdate, SyslogSettingsResponse,
    NetworkSettingsResponse, PortChangeRequest, CertificateInfo
)
from .service import network_service
from core.timeutil import utcnow

logger = logging.getLogger(__name__)


async def _get_vpn_ports_in_use(session: AsyncSession) -> set:
    """Raccoglie le porte usate dalle istanze VPN attive (OpenVPN, WireGuard)."""
    from sqlalchemy import text
    ports = set()
    for table in ("ovpn_instance", "wg_instance"):
        # The table exists only while its module is active. Savepoint: on
        # PostgreSQL the failed SELECT would abort the whole transaction and
        # every later query of the request with it (port change -> 500)
        try:
            async with session.begin_nested():
                res = await session.execute(text(f"SELECT port FROM {table} WHERE port IS NOT NULL"))
                ports.update(r[0] for r in res.fetchall())
        except Exception:
            pass
    return ports

router = APIRouter(prefix="/api/settings", tags=["Settings"])


# --- System Settings ---

@router.get("/system", response_model=SystemSettingsResponse)
async def get_system_settings(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session)
):
    """Get system settings."""
    result = await session.execute(select(SystemSettings).where(SystemSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings:
        # Create default settings
        settings = SystemSettings(id=1)
        session.add(settings)
        await session.commit()
        await session.refresh(settings)
    
    return SystemSettingsResponse(
        company_name=settings.company_name,
        primary_color=settings.primary_color,
        logo_url=settings.logo_url,
        favicon_url=settings.favicon_url,
        support_url=settings.support_url,
        default_language=getattr(settings, 'default_language', 'en') or 'en',
        password_max_age_days=getattr(settings, 'password_max_age_days', 0) or 0,
        wan_protection_enabled=getattr(settings, 'wan_protection_enabled', False) or False,
        updated_at=settings.updated_at
    )


@router.patch("/system", response_model=SystemSettingsResponse)
async def update_system_settings(
    data: SystemSettingsUpdate,
    current_user: User = Depends(require_permission("settings.manage")),
    session: AsyncSession = Depends(get_session)
):
    """Update system settings."""
    result = await session.execute(select(SystemSettings).where(SystemSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings:
        settings = SystemSettings(id=1)
        session.add(settings)
    
    # Update fields - allow setting to None for reset
    # Also convert empty strings to None for nullable fields
    update_data = data.model_dump(exclude_unset=True)

    # WAN edit protection is ONE-WAY: it can be enabled (e.g. by the installer
    # --protect-wan flag) but never disabled via the API. Disabling it would let an
    # admin reconfigure the WAN interface IP on the host infrastructure — a serious
    # security risk. Silently drop any attempt to turn it off.
    if update_data.get('wan_protection_enabled') is False:
        update_data.pop('wan_protection_enabled')

    # When protection is turned on, record the WAN interface name now (the default
    # route is still the real WAN). The lock then uses this stored name, so moving
    # the default route to a LAN afterwards cannot unlock the WAN (audit lead 16).
    if update_data.get('wan_protection_enabled') is True and not getattr(settings, 'wan_protection_interface', None):
        try:
            from core.network.utils import get_default_interface
            wan = get_default_interface()
        except Exception:
            wan = None
        if wan:
            update_data.setdefault('wan_protection_interface', wan)

    nullable_fields = {'logo_url', 'favicon_url', 'support_url'}
    for key, value in update_data.items():
        # Convert empty strings to None for nullable fields only
        if key in nullable_fields and value == '':
            value = None
        setattr(settings, key, value)
    
    settings.updated_at = utcnow()
    session.add(settings)
    await session.commit()
    await session.refresh(settings)

    # When password policy is enabled/changed, immediately backfill users with no expiry set
    if 'password_max_age_days' in update_data:
        from core.auth.service import apply_password_expiry_policy
        updated = await apply_password_expiry_policy(session, update_data['password_max_age_days'])
        if updated:
            await session.commit()
            logger.info(f"Password expiry policy applied to {updated} existing users")

    return SystemSettingsResponse(
        company_name=settings.company_name,
        primary_color=settings.primary_color,
        logo_url=settings.logo_url,
        favicon_url=settings.favicon_url,
        support_url=settings.support_url,
        default_language=getattr(settings, 'default_language', 'en') or 'en',
        password_max_age_days=getattr(settings, 'password_max_age_days', 0) or 0,
        wan_protection_enabled=getattr(settings, 'wan_protection_enabled', False) or False,
        updated_at=settings.updated_at
    )


# --- SMTP Settings ---

@router.get("/smtp", response_model=SMTPSettingsResponse)
async def get_smtp_settings(
    current_user: User = Depends(require_permission("smtp.view")),
    session: AsyncSession = Depends(get_session)
):
    """Get SMTP settings."""
    result = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings:
        settings = SMTPSettings(id=1)
        session.add(settings)
        await session.commit()
        await session.refresh(settings)
    
    return SMTPSettingsResponse(
        smtp_host=settings.smtp_host,
        smtp_port=settings.smtp_port,
        smtp_encryption=settings.smtp_encryption,
        smtp_username=settings.smtp_username,
        sender_email=settings.sender_email,
        sender_name=settings.sender_name,
        public_download_url=settings.public_download_url,
        updated_at=settings.updated_at
    )


@router.patch("/smtp", response_model=SMTPSettingsResponse)
async def update_smtp_settings(
    data: SMTPSettingsUpdate,
    current_user: User = Depends(require_permission("smtp.manage")),
    session: AsyncSession = Depends(get_session)
):
    """Update SMTP settings."""
    result = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    settings = result.scalar_one_or_none()

    if not settings:
        settings = SMTPSettings(id=1)
        session.add(settings)

    old_download_url = settings.public_download_url

    update_data = data.model_dump(exclude_unset=True)

    # The stored password belongs to the server it was entered for: a new
    # host, port, encryption or username without a new password drops it,
    # or smtp.manage could have the relay credential sent to its own server
    def changed(key, nullable=False):
        if key not in update_data or (update_data[key] is None and not nullable):
            return False
        return (update_data[key] or None) != (getattr(settings, key) or None)

    password_cleared = False
    if (settings.smtp_password and not update_data.get('smtp_password')
            and (changed('smtp_host') or changed('smtp_port') or changed('smtp_encryption')
                 or changed('smtp_username', nullable=True))):
        settings.smtp_password = None
        update_data.pop('smtp_password', None)
        password_cleared = True

    if update_data.get('smtp_password'):
        update_data['smtp_password'] = encrypt_setting(update_data['smtp_password'])
    nullable_fields = {'public_download_url', 'smtp_username', 'smtp_password'}
    for key, value in update_data.items():
        if key in nullable_fields:
            setattr(settings, key, value if value != '' else None)
        elif value is not None:
            setattr(settings, key, value)

    settings.updated_at = utcnow()
    session.add(settings)
    await session.commit()
    await session.refresh(settings)

    # Applica blocco nginx se public_download_url è cambiato
    if 'public_download_url' in update_data and settings.public_download_url != old_download_url:
        vpn_ports = await _get_vpn_ports_in_use(session)
        try:
            await network_service.update_public_download_block(
                settings.public_download_url,
                extra_reserved_ports=vpn_ports
            )
        except (ValueError, RuntimeError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            logger.error(f"Error updating public download nginx block: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Error updating public Nginx block")

    return SMTPSettingsResponse(
        smtp_host=settings.smtp_host,
        smtp_port=settings.smtp_port,
        smtp_encryption=settings.smtp_encryption,
        smtp_username=settings.smtp_username,
        sender_email=settings.sender_email,
        sender_name=settings.sender_name,
        public_download_url=settings.public_download_url,
        updated_at=settings.updated_at,
        password_cleared=password_cleared,
    )


from pydantic import BaseModel, EmailStr


class SMTPTestRequest(BaseModel):
    recipient_email: EmailStr


@router.post("/smtp/test")
async def test_smtp_settings(
    data: SMTPTestRequest,
    current_user: User = Depends(require_permission("smtp.manage")),
    session: AsyncSession = Depends(get_session)
):
    """
    Send a test email to verify SMTP configuration.
    Uses the saved SMTP settings from database.
    """
    # Get SMTP settings
    result = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings or not settings.smtp_host:
        raise HTTPException(
            status_code=400,
            detail="Configure SMTP settings first"
        )
    
    # Send test email
    from core.email import send_test_email
    
    result = await send_test_email(
        smtp_host=settings.smtp_host,
        smtp_port=settings.smtp_port,
        smtp_encryption=settings.smtp_encryption,
        smtp_username=settings.smtp_username,
        smtp_password=decrypt_setting(settings.smtp_password),
        sender_email=settings.sender_email,
        sender_name=settings.sender_name,
        recipient_email=data.recipient_email
    )
    
    if not result["success"]:
        raise HTTPException(status_code=500, detail=result["message"])
    
    return result


# --- Backup Settings ---

@router.get("/backup", response_model=BackupSettingsResponse)
async def get_backup_settings(
    current_user: User = Depends(require_permission("backup.view")),
    session: AsyncSession = Depends(get_session)
):
    """Get backup settings."""
    result = await session.execute(select(BackupSettings).where(BackupSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings:
        settings = BackupSettings(id=1)
        session.add(settings)
        await session.commit()
        await session.refresh(settings)
    
    return _backup_response(settings)


@router.patch("/backup", response_model=BackupSettingsResponse)
async def update_backup_settings(
    data: BackupSettingsUpdate,
    current_user: User = Depends(require_permission("backup.manage")),
    session: AsyncSession = Depends(get_session)
):
    """Update backup settings."""
    result = await session.execute(select(BackupSettings).where(BackupSettings.id == 1))
    settings = result.scalar_one_or_none()
    
    if not settings:
        settings = BackupSettings(id=1)
        session.add(settings)
    
    update_data = data.model_dump(exclude_unset=True)

    def changed(*keys):
        # None is skipped by the update below; "" and None both mean unset
        return any(update_data.get(k) is not None
                   and (update_data[k] or None) != (getattr(settings, k) or None)
                   for k in keys)

    # Where archives go, and whether they are encrypted, decides who can read
    # them: an archive holds every password hash and the VPN/PKI keys, so
    # this is backup.restore (root-equivalent), not backup.manage.
    destination = ("remote_protocol", "remote_host", "remote_port", "remote_user")
    if (changed(*destination) or update_data.get("remote_password")
            or "encryption_passphrase" in update_data) \
            and not current_user.has_permission("backup.restore"):
        raise HTTPException(
            status_code=403,
            detail="Destinazione remota e passphrase richiedono il permesso backup.restore",
        )

    if changed(*destination):
        # A different server is a different key: pin again at the next connection
        if changed("remote_host", "remote_port", "remote_protocol"):
            settings.remote_host_key = None
        # The stored password belongs to the old server: never send it elsewhere
        if not update_data.get("remote_password"):
            settings.remote_password = ""

    # Secrets are stored encrypted; "" clears the passphrase (no encryption)
    if "encryption_passphrase" in update_data:
        passphrase = update_data.pop("encryption_passphrase")
        settings.encryption_passphrase = encrypt_setting(passphrase) if passphrase else None
    if update_data.get("remote_password"):
        update_data["remote_password"] = encrypt_setting(update_data["remote_password"])

    for key, value in update_data.items():
        if value is not None:
            setattr(settings, key, value)

    settings.updated_at = utcnow()
    session.add(settings)
    await session.commit()
    await session.refresh(settings)

    return _backup_response(settings)


def _backup_response(settings: BackupSettings) -> BackupSettingsResponse:
    """Backup settings as returned by the API: never a password or the passphrase."""
    return BackupSettingsResponse(
        enabled=settings.enabled,
        frequency=settings.frequency,
        time=settings.time,
        retention_days=settings.retention_days,
        remote_protocol=settings.remote_protocol,
        remote_host=settings.remote_host,
        remote_port=settings.remote_port,
        remote_user=settings.remote_user,
        remote_path=settings.remote_path,
        remote_host_key=settings.remote_host_key,
        encryption_enabled=bool(settings.encryption_passphrase),
        last_run_status=settings.last_run_status,
        last_run_time=settings.last_run_time,
        updated_at=settings.updated_at
    )


# --- Syslog Settings ---

def _syslog_response(settings: SyslogSettings) -> SyslogSettingsResponse:
    """Build the response schema, replacing the CA cert PEM with a bool flag."""
    return SyslogSettingsResponse(
        enabled=settings.enabled,
        host=settings.host,
        port=settings.port,
        protocol=settings.protocol,
        facility=settings.facility,
        app_name=settings.app_name,
        forward_reads=settings.forward_reads,
        min_status=settings.min_status,
        tls_ca_cert_configured=bool(settings.tls_ca_cert),
        tls_verify=settings.tls_verify,
        last_error=settings.last_error,
        last_sent_at=settings.last_sent_at,
        updated_at=settings.updated_at,
    )


@router.get("/syslog", response_model=SyslogSettingsResponse)
async def get_syslog_settings(
    current_user: User = Depends(require_permission("settings.view")),
    session: AsyncSession = Depends(get_session)
):
    """Get external syslog forwarding settings."""
    result = await session.execute(select(SyslogSettings).where(SyslogSettings.id == 1))
    settings = result.scalar_one_or_none()

    if not settings:
        settings = SyslogSettings(id=1)
        session.add(settings)
        await session.commit()
        await session.refresh(settings)

    return _syslog_response(settings)


@router.patch("/syslog", response_model=SyslogSettingsResponse)
async def update_syslog_settings(
    data: SyslogSettingsUpdate,
    current_user: User = Depends(require_all_permissions(["settings.manage", "logs.view"])),
    session: AsyncSession = Depends(get_session)
):
    """Update syslog forwarding settings and reload the forwarder."""
    result = await session.execute(select(SyslogSettings).where(SyslogSettings.id == 1))
    settings = result.scalar_one_or_none()

    if not settings:
        settings = SyslogSettings(id=1)
        session.add(settings)

    for key, value in data.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(settings, key, value)

    settings.updated_at = utcnow()
    session.add(settings)
    await session.commit()
    await session.refresh(settings)

    # Reload the in-memory config and force reconnection with the new target.
    try:
        from core.audit.syslog import syslog_forwarder
        await syslog_forwarder.reload()
    except Exception as e:
        logger.error(f"Syslog forwarder reload failed: {e}")

    return _syslog_response(settings)


@router.post("/syslog/test")
async def test_syslog_settings(
    current_user: User = Depends(require_all_permissions(["settings.manage", "logs.view"])),
    session: AsyncSession = Depends(get_session)
):
    """Send a one-off test message to the configured syslog collector."""
    result = await session.execute(select(SyslogSettings).where(SyslogSettings.id == 1))
    settings = result.scalar_one_or_none()
    if not settings or not settings.host:
        raise HTTPException(status_code=400, detail="Syslog non configurato")

    from core.audit.syslog import syslog_forwarder
    outcome = await syslog_forwarder.test_send()
    if not outcome.get("success"):
        raise HTTPException(
            status_code=500,
            detail=f"Invio syslog fallito: {outcome.get('error')}"
        )
    return {"success": True}


# --- Network Settings ---

@router.get("/network", response_model=NetworkSettingsResponse)
async def get_network_settings(
    current_user: User = Depends(require_permission("settings.view"))
):
    """Get network (Nginx) settings."""
    return await network_service.get_network_settings()


async def _reserved_ports(session: AsyncSession) -> set:
    from core.system.ssh import ssh_ports
    extra_reserved = await _get_vpn_ports_in_use(session)
    extra_reserved.update(await ssh_ports())
    smtp_result = await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    smtp = smtp_result.scalar_one_or_none()
    if smtp and smtp.public_download_url:
        extra_reserved.add(network_service.get_public_download_port(smtp.public_download_url))
    return extra_reserved


@router.get("/network/port-change-preview")
async def preview_management_port_change(
    port: int,
    current_user: User = Depends(require_permission("settings.manage")),
    session: AsyncSession = Depends(get_session),
):
    """
    What a change to `port` means for the firewall: the INPUT rules that open
    the current port (to clone), and whether the caller may change them.
    """
    from core.firewall import mgmt_access
    try:
        network_service.validate_new_port(port, await _reserved_ports(session))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    current = await network_service._get_current_port()
    rules = await mgmt_access.rules_opening_port(session, current)
    return {
        "current_port": current,
        "rules": [mgmt_access.describe(r) for r in rules],
        "can_manage_firewall": current_user.has_permission("firewall.manage"),
    }


@router.post("/network/port")
async def update_management_port(
    data: PortChangeRequest,
    current_user: User = Depends(require_permission("settings.manage")),
    session: AsyncSession = Depends(get_session)
):
    """
    Update management port (restarts Nginx).

    Order matters: the rules for the new port are created and applied BEFORE
    nginx moves (INPUT ends with a DROP), removed again if nginx fails, and
    the old ones are retired only after nginx listens on the new port.
    WARNING: This will disconnect the current session.
    """
    from core.firewall import mgmt_access
    from core.firewall.naming import FirewallError
    from core.firewall.orchestrator import firewall_orchestrator

    touches_firewall = bool(data.clone_rule_ids or data.create_rule or data.old_rules == "disable")
    if touches_firewall and not current_user.has_permission("firewall.manage"):
        raise HTTPException(status_code=403, detail="Modificare le regole del firewall richiede firewall.manage")

    reserved = await _reserved_ports(session)
    try:
        network_service.validate_new_port(data.port, reserved)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    current = await network_service._get_current_port()
    if current == data.port:
        return {"status": "success", "message": "Port unchanged"}

    opening = await mgmt_access.rules_opening_port(session, current)
    by_id = {str(r.id): r for r in opening}
    if any(rid not in by_id for rid in data.clone_rule_ids):
        raise HTTPException(status_code=400, detail="Regole da copiare non valide: aggiorna l'anteprima")

    created = []
    try:
        if data.clone_rule_ids:
            created = await mgmt_access.clone_for_port(
                session, firewall_orchestrator, [by_id[i] for i in data.clone_rule_ids], data.port)
        elif data.create_rule:
            created = await mgmt_access.create_for_port(session, firewall_orchestrator, data.port)
        if created:
            await firewall_orchestrator.apply_rules(session)
        await session.commit()
    except FirewallError as e:
        await session.rollback()
        raise HTTPException(status_code=400, detail=f"Regole firewall non applicate, porta invariata: {e}")

    moved = False
    try:
        moved = await network_service.update_port(data.port, extra_reserved_ports=reserved)
    except Exception:
        logger.exception("Error updating management port")
    if not moved:
        if created:
            await mgmt_access.delete_rules(session, created)
            await firewall_orchestrator.apply_rules(session)
            await session.commit()
        raise HTTPException(status_code=500, detail="Riconfigurazione di nginx fallita: porta e firewall invariati")

    notes = []
    if data.old_rules == "disable" and opening:
        notes = await mgmt_access.retire_old(session, opening, current)
        try:
            await firewall_orchestrator.apply_rules(session)
            await session.commit()
        except FirewallError as e:
            await session.rollback()
            notes.append(f"Regole della porta precedente non modificate: {e}")
    return {"status": "success", "message": f"Port changed to {data.port}. Service reloaded.",
            "created_rules": [str(i) for i in created], "notes": notes}


@router.post("/network/ssl/renew", response_model=CertificateInfo)
async def renew_ssl_certificate(
    current_user: User = Depends(require_permission("settings.manage"))
):
    """
    Renew self-signed SSL certificate.
    WARNING: This will restart Nginx and drop connections.
    """
    try:
        return await network_service.renew_self_signed_cert()
    except Exception as e:
        logger.error(f"Error renewing SSL certificate: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post("/network/ssl/upload", response_model=CertificateInfo)
async def upload_ssl_certificate(
    cert_file: UploadFile = File(...),
    key_file: UploadFile = File(...),
    ca_file: Optional[UploadFile] = File(None),
    current_user: User = Depends(require_permission("settings.manage"))
):
    """
    Upload custom SSL certificate and private key.
    Optionally upload a CA Bundle/Chain (ca_file) to append to the certificate.
    WARNING: This will restart Nginx and drop connections.
    """
    try:
        cert_content = await cert_file.read()
        key_content = await key_file.read()

        ca_content = None
        if ca_file:
            ca_content = await ca_file.read()

        return await network_service.upload_custom_cert(cert_content, key_content, ca_content)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Error uploading SSL certificate: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")

