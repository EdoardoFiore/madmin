"""
OpenVPN Module - API Router

FastAPI endpoints for OpenVPN server management.
"""
import html
import logging
import io
import re
from datetime import timedelta
import uuid
from typing import List, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, delete
from sqlmodel import SQLModel
import qrcode

from core.database import get_session
from core.auth.dependencies import require_permission
from core.auth.models import User

from .models import (
    OvpnInstance, OvpnInstanceCreate, OvpnInstanceRead,
    OvpnClient, OvpnClientCreate, OvpnClientRead, OvpnClientAccount, OvpnClientsFromDirectory,
    OvpnGroup, OvpnGroupCreate, OvpnGroupRead,
    OvpnGroupMember, OvpnGroupMemberRead,
    OvpnGroupRule, OvpnGroupRuleCreate, OvpnGroupRuleRead, OvpnGroupRuleUpdate,
    RuleOrderUpdate, FirewallPolicyUpdate, OvpnRoutingUpdate,
    OvpnSiteToSiteUpdate,
    OvpnMagicToken, SendConfigRequest, PKIStatusRead, CertRenewRequest,
)
from core.validation import VpnInstanceValidators, iface_list
import ipaddress
import json
from fastapi import UploadFile, File, Form, Query
from core.network.utils import get_public_ip, get_public_ip_cached
from .service import openvpn_service
from . import access as ovpnaccess
from . import auth as ovpnauth
from . import delivery
from . import pki as ovpnpki
from . import sync as ovpnsync
from core import vault
from core.events import service as events
from core.identity import api as identity
from core.identity.models import ImportRequest
from core.network.service import NetworkService
from core.timeutil import utcnow

logger = logging.getLogger(__name__)
router = APIRouter()


async def _apply(db: AsyncSession, instance_id: Optional[str] = None, up: Optional[str] = None,
                 down: Optional[str] = None) -> Optional[dict]:
    """Send the whole set to madmind after a change already committed: the
    reply, or None when madmind did not take it (logged, the change stays in
    the database and goes out with the next apply or at madmind's start)."""
    ovpnauth.start()
    try:
        reply = await ovpnsync.apply(db, up=up, down=down)
    except ovpnsync.OvpnSyncError as e:
        logger.error(f"OpenVPN: set not applied ({instance_id or '*'}): {e}")
        return None
    if instance_id:
        why = ovpnsync.failed(reply, instance_id)
        if why:
            logger.error(f"OpenVPN {instance_id}: {why}")
    return reply

# From the first open the link lives this much longer at most: enough to
# reload the page, scan the QR and fetch the file, not the rest of the day
# for whoever sees it later (a forwarded mail, a proxy or access log).
MAGIC_TOKEN_GRACE_MINUTES = delivery.GRACE_MINUTES

SUSPENDED = ("Client sospeso: la persona non è più in un gruppo della directory a cui è dato questo server. "
             "Rimetterla nel gruppo, oppure mantenere il client a mano")


# =========================================================================
# SYSTEM
# =========================================================================

@router.get("/system/interfaces")
async def get_network_interfaces(
    _user: User = Depends(require_permission("openvpn.view"))
):
    """
    Return list of physical network interfaces.
    Used for route interface selection in split tunnel mode.
    """
    interfaces = NetworkService.get_interfaces()
    return {"interfaces": interfaces}


# =========================================================================
# INSTANCES
# =========================================================================

@router.get("/instances", response_model=List[OvpnInstanceRead])
async def list_instances(
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """List all OpenVPN instances."""
    result = await db.execute(select(OvpnInstance))
    instances = result.scalars().all()
    live = await ovpnsync.status()
    
    response = []
    for inst in instances:
        # Get client count
        count_result = await db.execute(
            select(func.count()).select_from(OvpnClient).where(
                (OvpnClient.instance_id == inst.id) & (OvpnClient.revoked == False)
            )
        )
        client_count = count_result.scalar() or 0
        
        # Check real status
        is_running = ovpnsync.is_running(live, inst.id)
        
        response.append(OvpnInstanceRead(
            **inst.model_dump(exclude={"status", "clients", "groups"}),
            status="running" if is_running else "stopped",
            client_count=client_count
        ))
    
    return response


@router.post("/instances", response_model=OvpnInstanceRead, status_code=201)
async def create_instance(
    data: OvpnInstanceCreate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Create new OpenVPN instance with PKI."""
    # Generate instance ID from name
    instance_id = re.sub(r'[^a-z0-9]', '', data.name.lower())[:20]
    if not instance_id:
        raise HTTPException(400, "Il nome deve contenere almeno una lettera o cifra")

    # Check if exists
    existing = await db.execute(
        select(OvpnInstance).where(OvpnInstance.id == instance_id)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(400, "Instance with this name already exists")
    
    # Check port
    port_check = await db.execute(
        select(OvpnInstance).where(OvpnInstance.port == data.port)
    )
    if port_check.scalar_one_or_none():
        raise HTTPException(400, f"Port {data.port} already in use")
    
    # Generate interface name
    interface = f"tun{data.port % 100}"
    
    # Create instance record
    instance = OvpnInstance(
        id=instance_id,
        name=data.name,
        port=data.port,
        protocol=data.protocol,
        subnet=data.subnet,
        interface=interface,
        tunnel_mode=data.tunnel_mode,
        routes=data.routes,
        dns_servers=data.dns_servers,
        cipher=data.cipher,
        cert_duration_days=data.cert_duration_days,
        endpoint=data.endpoint,
        nat_lan=data.nat_lan,
        status="stopped"
    )
    # CA, server certificate, tls-crypt-v2 key and CRL made by madmind (2.27.0)
    try:
        await ovpnpki.create(instance, f"{data.name} CA", data.cert_duration_days)
    except ovpnpki.PkiError as e:
        raise HTTPException(503, f"PKI non creata da madmind: {e}")
    try:
        ovpnsync.server_spec(instance, [], await vault.key_id())
    except (ValueError, TypeError, vault.VaultError) as e:
        raise HTTPException(400, f"Configurazione non valida: {e}")
    db.add(instance)
    await db.commit()
    # madmind writes the configuration (stopped until /start)
    await _apply(db, instance_id)
    
    return OvpnInstanceRead(
        **instance.model_dump(exclude={"status", "clients", "groups"}),
        status="stopped",
        client_count=0
    )


@router.get("/instances/{instance_id}", response_model=OvpnInstanceRead)
async def get_instance(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """Get a single OpenVPN instance by ID."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Get client count
    count_result = await db.execute(
        select(func.count()).select_from(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) & (OvpnClient.revoked == False)
        )
    )
    client_count = count_result.scalar() or 0
    
    is_running = ovpnsync.is_running(await ovpnsync.status(), instance_id)
    
    return OvpnInstanceRead(
        **instance.model_dump(exclude={"status", "clients", "groups"}),
        status="running" if is_running else "stopped",
        client_count=client_count
    )


class OvpnInstanceUpdate(VpnInstanceValidators):
    """Schema for updating instance settings."""
    name: Optional[str] = None
    endpoint: Optional[str] = None
    nat_lan: Optional[bool] = None  # the firewall follows the commit
    auth_mode: Optional[Literal["cert", "cert_password"]] = None  # restarts the server
    require_totp: Optional[bool] = None


@router.patch("/instances/{instance_id}")
async def update_instance(
    instance_id: str,
    data: OvpnInstanceUpdate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Update instance settings (name, endpoint, NAT towards the LANs)."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Update fields
    if data.name is not None:
        instance.name = data.name
    if data.endpoint is not None:
        instance.endpoint = data.endpoint if data.endpoint else None
    if data.nat_lan is not None:
        if instance.direction != "server":
            raise HTTPException(400, "NAT verso le LAN valido solo per istanze in modalità server")
        instance.nat_lan = data.nat_lan
    changed_auth = data.auth_mode is not None and data.auth_mode != instance.auth_mode
    if changed_auth:
        if instance.direction != "server":
            raise HTTPException(400, "Autenticazione utenti valida solo per istanze in modalità server")
        if data.auth_mode == "cert":
            await _may_drop_passwords(db, instance)
            instance.require_totp = False
        instance.auth_mode = data.auth_mode
    changed_totp = data.require_totp is not None and data.require_totp != instance.require_totp
    if changed_totp:
        if data.require_totp and (instance.direction != "server" or instance.auth_mode == "cert"):
            raise HTTPException(400, "Il codice temporaneo si può chiedere solo insieme a nome utente e password")
        instance.require_totp = data.require_totp
    
    instance.updated_at = utcnow()
    await db.commit()

    if changed_totp:
        # nothing for madmind: the logins are decided here (auth.py)
        events.user("openvpn.totp_required" if instance.require_totp else "openvpn.totp_not_required",
                    f"{instance.name}: one-time code {'required' if instance.require_totp else 'not required'}",
                    module="openvpn", obj=instance_id, data={"instance": instance_id}, level="warning")
    if changed_auth:
        events.user("openvpn.auth_mode", f"{instance.name}: sign-in with {instance.auth_mode}", module="openvpn",
                    obj=instance_id, data={"instance": instance_id, "mode": instance.auth_mode}, level="warning")
        reply = await _apply(db, instance_id)
        why = "madmind non risponde" if reply is None else ovpnsync.failed(reply, instance_id)
        if why:
            # said, not hidden: until it is applied the server asks what it asked before
            raise HTTPException(503, f"Salvato ma non applicato al server: {why}")
    
    return {"success": True, "message": "Instance updated"}


async def _may_drop_passwords(db: AsyncSession, instance: OvpnInstance) -> None:
    """With the certificate alone nothing would stop who left the directory's group."""
    names = await identity.users_of(db, "openvpn", instance.id)
    if names:
        raise HTTPException(409, "Il server è dato a gruppi della directory: toglierlo prima dai profili di accesso "
                                 + ", ".join(names))
    held = (await db.execute(select(OvpnClient.name).where(
        OvpnClient.instance_id == instance.id, OvpnClient.suspended == True,  # noqa: E712
        OvpnClient.revoked == False))).scalars().all()  # noqa: E712
    if held:
        raise HTTPException(409, "Client sospesi che col solo certificato rientrerebbero, da revocare o mantenere a "
                                 "mano prima: " + ", ".join(held[:10]))


@router.delete("/instances/{instance_id}", status_code=204)
async def delete_instance(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Delete OpenVPN instance."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    

    is_server = instance.direction != "client"
    if is_server:
        # Delete magic tokens (no cascade configured on DB)
        await db.execute(
            delete(OvpnMagicToken).where(
                OvpnMagicToken.client_id.in_(
                    select(OvpnClient.id).where(OvpnClient.instance_id == instance_id)
                )
            )
        )

    # Delete from database (cascades to clients, groups, etc.)
    await db.delete(instance)
    await db.commit()
    await identity.forget(db, "openvpn", instance_id)
    # madmind stops the unit and removes the configuration (no longer in the
    # set): a client's profile directory, a server's CCD directory
    await _apply(db)
    if is_server:
        # madmind removed what it wrote; the directory may still hold the
        # easy-rsa folder of an instance from before 2.27.0
        try:
            await ovpnpki.drop_files(instance_id, purge=True)
        except ovpnpki.PkiError as e:
            logger.warning(f"OpenVPN {instance_id}: directory not removed: {e}")
    logger.info(f"Deleted instance {instance_id} and all related files")


@router.post("/instances/{instance_id}/start")
async def start_instance(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Start OpenVPN instance."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    try:
        reply = await ovpnsync.apply(db, up=instance.id)
    except ovpnsync.OvpnSyncError as e:
        raise HTTPException(500, f"Impossibile avviare istanza: {e}")
    why = ovpnsync.failed(reply, instance.id)
    if why:
        # the unit did not start: the set as the database has it again
        await _apply(db)
        raise HTTPException(500, f"Impossibile avviare istanza: {why}")
    # Desired state: madmind starts it again at boot, the firewall follows
    instance.enabled = True
    instance.status = "running"
    await db.commit()
    return {"status": "running"}


@router.post("/instances/{instance_id}/stop")
async def stop_instance(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Stop OpenVPN instance."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    try:
        reply = await ovpnsync.apply(db, down=instance.id)
    except ovpnsync.OvpnSyncError as e:
        raise HTTPException(500, f"Impossibile fermare istanza: {e}")
    why = ovpnsync.failed(reply, instance.id)
    if why and instance.id not in reply.get("skipped", {}):
        raise HTTPException(500, f"Impossibile fermare istanza: {why}")
    # Desired state: must stay DOWN across restarts
    instance.enabled = False
    instance.status = "stopped"
    await db.commit()
    return {"status": "stopped"}


@router.patch("/instances/{instance_id}/routing")
async def update_instance_routing(
    instance_id: str,
    data: OvpnRoutingUpdate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Update routing mode for an instance."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    if data.tunnel_mode not in ["full", "split"]:
        raise HTTPException(400, "Invalid tunnel mode")
    
    if data.tunnel_mode == "split" and not data.routes:
        raise HTTPException(400, "Split tunnel requires at least one route")
    
    # Update instance
    instance.tunnel_mode = data.tunnel_mode
    instance.routes = data.routes
    if data.dns_servers is not None:  # Allow empty list to clear DNS
        instance.dns_servers = data.dns_servers
    instance.updated_at = utcnow()
    
    try:
        ovpnsync.server_spec(instance, [], await vault.key_id())
    except (ValueError, TypeError, vault.VaultError) as e:
        await db.rollback()
        raise HTTPException(400, f"Routing non valido: {e}")
    await db.commit()
    await db.refresh(instance)
    
    # madmind writes the configuration; a running server restarts on it
    reply = await _apply(db, instance_id)
    restarted = bool(reply) and instance_id in reply.get("restarted", [])
    
    return {
        "success": True,
        "message": ("Routing aggiornato. Istanza riavviata: i client si riconnettono con le nuove rotte."
                    if restarted else "Routing aggiornato."),
        "tunnel_mode": instance.tunnel_mode,
        "routes": instance.routes
    }


@router.patch("/instances/{instance_id}/site-to-site")
async def update_instance_site_to_site(
    instance_id: str,
    data: OvpnSiteToSiteUpdate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Enable/disable server-mode site-to-site (NAT-exempt) routing."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")

    if instance.direction != "server":
        raise HTTPException(400, "Site-to-site valido solo per istanze in modalità server")

    validated_lans: list[str] = []
    if data.enabled:
        if not data.lans:
            raise HTTPException(400, "Site-to-site richiede almeno un LAN CIDR")
        for cidr in data.lans:
            try:
                net = ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                raise HTTPException(400, f"CIDR non valido: {cidr}")
            validated_lans.append(str(net))

    instance.site_to_site = data.enabled
    instance.site_to_site_lans = validated_lans
    instance.updated_at = utcnow()

    await db.commit()
    await db.refresh(instance)

    # madmind writes the configuration (site-to-site LANs pushed to the
    # clients); a running server restarts on it
    await _apply(db, instance_id)

    return {
        "success": True,
        "site_to_site": instance.site_to_site,
        "site_to_site_lans": instance.site_to_site_lans,
    }


# =========================================================================
# CLIENT MODE — import, upstream-status, reconnect
# =========================================================================

@router.post("/instances/import")
async def import_client_instance(
    config: UploadFile = File(...),
    name: str = Form(...),
    client_lan_interfaces: str = Form(default="[]"),
    tunnel_mode: str = Form(default="full"),
    auth_username: Optional[str] = Form(default=None),
    auth_password: Optional[str] = Form(default=None),
    dry_run: bool = Query(default=False),
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage")),
):
    """Import a .ovpn client config and run MADMIN as a VPN client (LAN gateway).

    Pass ?dry_run=true to get a parsed preview without persisting anything.
    """

    config_text = (await config.read()).decode("utf-8", errors="replace")
    parsed = openvpn_service.parse_imported_ovpn(config_text)

    if dry_run:
        return {
            "endpoint": f"{parsed['remote_host']}:{parsed['remote_port']}" if parsed["remote_host"] else None,
            "proto": parsed["proto"],
            "auth_required": parsed["auth_user_pass_required"],
            "has_ca": bool(parsed["ca"]),
            "has_cert": bool(parsed["cert"]),
            "has_key": bool(parsed["key"]),
            "has_tls": bool(parsed["tls_crypt"] or parsed["tls_crypt_v2"] or parsed["tls_auth"]),
            "warnings": parsed["warnings"],
        }

    if not parsed["remote_host"]:
        raise HTTPException(400, "Configurazione non valida: direttiva 'remote' non trovata")
    if not parsed["ca"]:
        raise HTTPException(400, "CA certificate mancante (blocco inline <ca> richiesto)")
    if parsed["auth_user_pass_required"] and not (auth_username and auth_password):
        raise HTTPException(400, "Il server richiede credenziali (auth_username e auth_password obbligatori)")

    try:
        lan_ifaces = json.loads(client_lan_interfaces)
        if not isinstance(lan_ifaces, list):
            raise ValueError
    except Exception:
        raise HTTPException(400, "client_lan_interfaces deve essere un JSON array")
    try:
        lan_ifaces = iface_list(lan_ifaces, "client_lan_interfaces")
    except ValueError as e:
        raise HTTPException(400, str(e))

    sanitized = re.sub(r'[^a-zA-Z0-9_-]', '_', name.lower())[:20]
    instance_id = f"cli_{sanitized}"
    iface_name = f"tcli{re.sub(r'[^a-zA-Z0-9]', '', sanitized)[:11]}"[:15]

    existing = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    if existing.scalar_one_or_none():
        raise HTTPException(400, f"Istanza '{instance_id}' già esistente")

    upstream_endpoint = f"{parsed['remote_host']}:{parsed['remote_port']}"
    dup = await db.execute(
        select(OvpnInstance).where(
            (OvpnInstance.direction == "client") &
            (OvpnInstance.upstream_endpoint == upstream_endpoint)
        )
    )
    if dup.scalar_one_or_none():
        raise HTTPException(400, f"Esiste già un'istanza client verso {upstream_endpoint}")

    # The key blocks and the password are kept sealed by madmind (2.26.0)
    from core import vault
    try:
        sealed_config = await ovpnsync.seal_profile(config_text)
        sealed_password = await vault.seal("ovpn_password", auth_password) if auth_password else None
    except (ValueError, vault.VaultError) as e:
        raise HTTPException(400, f"Chiave o password del profilo non valida: {e}")

    instance = OvpnInstance(
        id=instance_id,
        name=name,
        port=None,
        subnet=None,
        interface=iface_name,
        protocol=parsed.get("proto", "udp"),
        direction="client",
        upstream_endpoint=upstream_endpoint,
        upstream_protocol=parsed.get("proto", "udp"),
        imported_config=sealed_config,
        client_lan_interfaces=lan_ifaces,
        tunnel_mode=tunnel_mode,
        auth_user_pass_required=parsed["auth_user_pass_required"],
        auth_username=auth_username,
        auth_password=sealed_password,
        auto_restart=True,
        upstream_status="unknown",
        # started now and again at boot
        enabled=True,
    )
    try:
        ovpnsync.client_spec(instance, await vault.key_id())
    except (ValueError, TypeError, vault.VaultError) as e:
        raise HTTPException(400, f"Configurazione non valida: {e}")
    db.add(instance)
    await db.commit()
    await db.refresh(instance)

    # madmind writes the profile files and starts openvpn-client@
    reply = await _apply(db, instance.id)
    started = reply is not None and not ovpnsync.failed(reply, instance.id)
    instance.status = "running" if started else "stopped"
    await db.commit()

    return {
        "id": instance.id,
        "status": "running" if started else "stopped",
        "upstream": upstream_endpoint,
        "interface": iface_name,
        "warnings": parsed["warnings"],
    }


@router.get("/instances/{instance_id}/upstream-status")
async def get_upstream_status(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view")),
):
    """Return current upstream connection state for a client-mode instance."""

    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Istanza non trovata")
    if instance.direction != "client":
        raise HTTPException(400, "Endpoint disponibile solo per istanze client")

    status = ovpnsync.upstream_status(await ovpnsync.status(), instance.id)

    # Persist state
    instance.upstream_status = status["state"].lower()
    if status["connected"]:
        instance.upstream_last_handshake = utcnow()
    await db.commit()

    return {
        "instance_id": instance_id,
        "upstream_endpoint": instance.upstream_endpoint,
        **status,
    }


@router.post("/instances/{instance_id}/reconnect")
async def reconnect_instance(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage")),
):
    """Restart a client-mode instance (stop + re-materialize + start)."""

    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Istanza non trovata")
    if instance.direction != "client":
        raise HTTPException(400, "Endpoint disponibile solo per istanze client")

    # Stopped, then started again from the stored profile
    await _apply(db, instance.id, down=instance.id)
    reply = await _apply(db, instance.id, up=instance.id)
    started = reply is not None and not ovpnsync.failed(reply, instance.id)

    instance.upstream_status = "unknown"
    if started:
        instance.enabled = True
        instance.status = "running"
    await db.commit()

    return {"status": "running" if started else "stopped"}


# =========================================================================
# PKI
# =========================================================================

@router.get("/instances/{instance_id}/pki/status", response_model=PKIStatusRead)
async def get_pki_status(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """Get PKI status for an instance."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Count revoked clients
    revoked_result = await db.execute(
        select(func.count()).select_from(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) & (OvpnClient.revoked == True)
        )
    )
    revoked_count = revoked_result.scalar() or 0
    
    return PKIStatusRead(
        ca_expiry=instance.ca_cert_expiry,
        ca_days_remaining=openvpn_service.get_cert_days_remaining(instance.ca_cert_expiry) if instance.ca_cert_expiry else None,
        server_cert_expiry=instance.server_cert_expiry,
        server_cert_days_remaining=openvpn_service.get_cert_days_remaining(instance.server_cert_expiry) if instance.server_cert_expiry else None,
        revoked_clients_count=revoked_count
    )


@router.post("/instances/{instance_id}/pki/renew-server")
async def renew_server_cert(
    instance_id: str,
    data: CertRenewRequest = None,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Renew server certificate."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    days = data.duration_days if data and data.duration_days else instance.cert_duration_days
    
    try:
        await ovpnpki.renew_server(instance, days)
    except ovpnpki.PkiError as e:
        raise HTTPException(503, f"Failed to renew certificate: {e}")
    instance.updated_at = utcnow()
    new_expiry = instance.server_cert_expiry
    await db.commit()

    # A new certificate: madmind writes it and restarts a running server
    reply = await _apply(db, instance_id)
    was_running = bool(reply) and instance_id in reply.get("restarted", [])

    return {
        "success": True,
        "message": "Server certificate renewed",
        "new_expiry": new_expiry,
        "restarted": was_running
    }


# =========================================================================
# CLIENTS
# =========================================================================

@router.get("/instances/{instance_id}/clients", response_model=List[OvpnClientRead])
async def list_clients(
    instance_id: str,
    limit: Optional[int] = Query(None, ge=1, le=1000, description="Page size (default: all)"),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """List clients for an instance with connection status."""
    result = await db.execute(
        select(OvpnClient).where(OvpnClient.instance_id == instance_id)
        .order_by(OvpnClient.created_at, OvpnClient.id)
        .offset(offset).limit(limit)
    )
    clients = result.scalars().all()
    
    # Get connected clients
    connected = ovpnsync.connected_clients(await ovpnsync.status(), instance_id)
    connected_map = {c['common_name']: c for c in connected}
    accounts = await _accounts(db, clients)
    
    response = []
    
    for client in clients:
        conn_info = connected_map.get(client.name, {})
        
        live_connected_since = (
            openvpn_service.parse_connected_since(conn_info) if conn_info else None
        )

        # Use live connection time if available, otherwise None (as requested by user to avoid stale data)
        display_last_connection = live_connected_since

        response.append(OvpnClientRead(
            id=client.id,
            name=client.name,
            allocated_ip=client.allocated_ip,
            cert_expiry=client.cert_expiry,
            cert_days_remaining=openvpn_service.get_cert_days_remaining(client.cert_expiry) if client.cert_expiry else None,
            revoked=client.revoked,
            created_at=client.created_at,
            last_connection=display_last_connection,
            is_connected=bool(conn_info),
            connected_since=live_connected_since,
            bytes_received=conn_info.get('bytes_received'),
            bytes_sent=conn_info.get('bytes_sent'),
            account=accounts.get(client.account_id),
            managed=client.managed,
            suspended=client.suspended,
        ))
    
    return response


@router.post("/instances/{instance_id}/clients", response_model=OvpnClientRead, status_code=201)
async def create_client(
    instance_id: str,
    data: OvpnClientCreate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Create new client with certificate."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Client name: validated by OvpnClientCreate (fullmatch; '$' alone let a
    # trailing newline into the PKI file names and the profile)
    
    days = data.cert_duration_days if data.cert_duration_days else instance.cert_duration_days
    await _check_account(db, data.account_id)

    # remote_lans becomes a forward ACCEPT ahead of the instance default policy,
    # which only openvpn.manage may change. A .clients-only user must not widen
    # the firewall through this API-only field (audit lead 8).
    if data.remote_lans and not _user.has_permission("openvpn.manage"):
        raise HTTPException(
            403, "remote_lans ha effetto sul firewall: richiede il permesso openvpn.manage"
        )

    # Validate remote_lans CIDRs
    remote_lans = []
    for cidr in (data.remote_lans or []):
        try:
            ipaddress.ip_network(cidr, strict=False)
            remote_lans.append(cidr)
        except ValueError:
            raise HTTPException(400, f"Invalid CIDR in remote_lans: {cidr}")

    # a client of somebody a profile gives this server to follows the profile too
    managed = await identity.granted(db, data.account_id, "openvpn", instance_id)
    async with ovpnaccess.clients_lock(instance_id):
        # Check if exists
        existing = await db.execute(
            select(OvpnClient).where(
                (OvpnClient.instance_id == instance_id) & 
                (OvpnClient.name == data.name)
            )
        )
        if existing.scalar_one_or_none():
            raise HTTPException(400, "Client with this name already exists")

        # Create client record
        client = OvpnClient(
            instance_id=instance_id,
            name=data.name,
            allocated_ip=await openvpn_service.allocate_client_ip(db, instance),
            remote_lans=remote_lans,
            account_id=data.account_id,
            managed=managed,
        )
        # Certificate and key made by madmind (the key kept sealed)
        try:
            await ovpnpki.issue_client(instance, client, days)
        except ovpnpki.PkiError as e:
            raise HTTPException(503, f"Failed to generate certificate: {e}")
        db.add(client)
        await db.commit()
        await db.refresh(client)

    # madmind writes the CCD file (address with the subnet's mask, an iroute
    # per remote LAN); remote LANs also add a kernel route, so a running
    # server restarts only then
    await _apply(db, instance_id)

    # If group_id is provided, assign client to group
    if data.group_id:
        # Validate group exists and belongs to this instance
        group_result = await db.execute(
            select(OvpnGroup).where(
                (OvpnGroup.id == data.group_id) & 
                (OvpnGroup.instance_id == instance_id)
            )
        )
        group = group_result.scalar_one_or_none()
        if group:
            # Create group membership
            member = OvpnGroupMember(group_id=data.group_id, client_id=client.id)
            db.add(member)
            await db.commit()
    if managed:
        identity.give_soon()  # its firewall groups
    
    return OvpnClientRead(
        id=client.id,
        name=client.name,
        allocated_ip=client.allocated_ip,
        cert_expiry=client.cert_expiry,
        cert_days_remaining=openvpn_service.get_cert_days_remaining(client.cert_expiry),
        revoked=False,
        created_at=client.created_at,
        last_connection=None,
        remote_lans=client.remote_lans or [],
        account=(await _accounts(db, [client])).get(client.account_id),
        managed=client.managed,
        is_connected=False
    )


async def _accounts(db: AsyncSession, clients) -> dict:
    ids = list({c.account_id for c in clients if c.account_id})
    return {a.id: a for a in await identity.list_accounts(db, ids=ids)} if ids else {}


async def _check_account(db: AsyncSession, account_id: Optional[uuid.UUID]) -> None:
    if account_id and not await identity.list_accounts(db, ids=[account_id]):
        raise HTTPException(404, "Account non trovato")


@router.put("/instances/{instance_id}/clients/{client_name}/account")
async def set_client_account(
    instance_id: str,
    client_name: str,
    data: OvpnClientAccount,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Whose client it is: the account whose password it needs on a server
    with user name and password. Another person's session is closed."""
    client = (await db.execute(select(OvpnClient).where(
        (OvpnClient.instance_id == instance_id) & (OvpnClient.name == client_name)
    ))).scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    await _check_account(db, data.account_id)
    if client.account_id == data.account_id:
        return {"success": True}
    client.account_id = data.account_id
    client.managed = await identity.granted(db, data.account_id, "openvpn", instance_id)
    client.suspended = False
    await db.execute(delete(OvpnGroupMember).where(
        OvpnGroupMember.client_id == client.id, OvpnGroupMember.managed == True))  # noqa: E712
    await db.commit()
    if client.managed:
        identity.give_soon()
    instance = await db.get(OvpnInstance, instance_id)
    if instance.auth_mode != "cert":
        await ovpnsync.kill(instance_id, client_name)
    events.user("openvpn.client_account", f"account of client {client_name} changed", module="openvpn",
                obj=client_name, data={"instance": instance_id, "account": str(data.account_id or "")})
    return {"success": True}


@router.post("/instances/{instance_id}/clients/{client_name}/keep")
async def keep_client(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """A suspended client kept by hand: it connects again and no longer
    follows the directory's groups."""
    client = (await db.execute(select(OvpnClient).where(
        (OvpnClient.instance_id == instance_id) & (OvpnClient.name == client_name)
    ))).scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    if not client.suspended:
        raise HTTPException(400, "Il client non è sospeso")
    client.managed = client.suspended = False
    await db.commit()
    events.user("openvpn.client_kept", f"client {client_name} kept outside the access profiles", module="openvpn",
                obj=client_name, data={"instance": instance_id}, level="warning")
    return {"success": True}


@router.post("/instances/{instance_id}/clients/from-directory", status_code=201)
async def create_clients_from_directory(
    instance_id: str,
    data: OvpnClientsFromDirectory,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """A client for each person picked in the directory, named after their
    login. Who already has one on this server is left as they are."""
    instance = await db.get(OvpnInstance, instance_id)
    if not instance or instance.direction != "server":
        raise HTTPException(404, "Instance not found")
    if data.group_id:
        group = await db.get(OvpnGroup, data.group_id)
        if group is None or group.instance_id != instance_id:
            raise HTTPException(404, "Group not found")
    accounts = await identity.import_accounts(db, data)
    created, skipped, error, follow = [], [], None, False
    async with ovpnaccess.clients_lock(instance_id):
        rows = (await db.execute(select(OvpnClient.name, OvpnClient.account_id, OvpnClient.revoked)
                                 .where(OvpnClient.instance_id == instance_id))).all()
        names = {r[0].lower() for r in rows}
        served = {r[1] for r in rows if r[1] and not r[2]}
        for account in accounts:
            if account.id in served:
                skipped.append(account.login)
                continue
            managed = await identity.granted(db, account.id, "openvpn", instance_id)
            try:
                client = await ovpnaccess.new_client(db, instance, ovpnaccess.client_name(account.login, names),
                                                     account.id, managed=managed)
            except (ValueError, ovpnpki.PkiError) as e:
                error = str(e)  # no address left, madmind not answering: the same for the next ones
                break
            if data.group_id:
                db.add(OvpnGroupMember(group_id=data.group_id, client_id=client.id))
            await db.commit()
            names.add(client.name.lower())
            created.append(client.name)
            follow = follow or managed
    if follow:
        identity.give_soon()
    if created:
        await _apply(db, instance_id)
    if error and not created:
        raise HTTPException(503, f"Nessun client creato: {error}")
    return {"created": created, "skipped": skipped, "error": error}


@router.get("/identity/sources")
async def identity_sources(
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """The directories people can be picked from."""
    return await identity.sources(db)


@router.get("/identity/users")
async def identity_users(
    provider_id: uuid.UUID, q: str = "", group: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    return await identity.search_users(db, provider_id, q, group)


@router.get("/identity/groups")
async def identity_groups(
    provider_id: uuid.UUID, q: str = "",
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    return await identity.search_groups(db, provider_id, q)


@router.get("/identity/accounts")
async def identity_accounts(
    q: str = "",
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """People MADMIN knows already, local ones included."""
    return await identity.list_accounts(db, q)


@router.post("/identity/accounts", status_code=201)
async def identity_import(
    data: ImportRequest,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    return await identity.import_accounts(db, data)


@router.delete("/instances/{instance_id}/clients/{client_name}", status_code=204)
async def revoke_client(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Revoke client certificate."""
    result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name)
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    # Revoke certificate: a new CRL (madmind writes it, read at the next connection)
    instance = (await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))).scalar_one_or_none()
    if instance is not None and instance.ca_key:
        try:
            await ovpnpki.revoke_client(instance, client)
        except ovpnpki.PkiError as e:
            raise HTTPException(503, f"CRL non aggiornata da madmind: {e}")

    # Remove from any group memberships (revoked clients shouldn't have firewall rules)
    await db.execute(
        OvpnGroupMember.__table__.delete().where(OvpnGroupMember.client_id == client.id)
    )

    # Mark as revoked
    client.revoked = True
    client.revoked_at = utcnow()
    await db.commit()
    # madmind removes the CCD file; the session still up is closed now (the
    # CRL refuses the reconnection)
    await _apply(db, instance_id)
    if await ovpnsync.kill(instance_id, client_name):
        logger.info(f"OpenVPN {instance_id}: revoked client {client_name} disconnected")


@router.delete("/instances/{instance_id}/clients/{client_name}/permanent", status_code=204)
async def delete_client_permanent(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Permanently delete a client (must be revoked first)."""
    result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name)
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    if not client.revoked:
        raise HTTPException(400, "Client must be revoked before permanent deletion")
    
    # Remove from any group memberships
    await db.execute(
        OvpnGroupMember.__table__.delete().where(OvpnGroupMember.client_id == client.id)
    )
    
    # Remove from database
    await db.delete(client)
    await db.commit()
    
    logger.info(f"Permanently deleted client {client_name} from instance {instance_id}")


@router.post("/instances/{instance_id}/clients/{client_name}/restore")
async def restore_client(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Restore a revoked client by generating a new certificate."""
    # Get instance
    inst_result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = inst_result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Get client
    result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name)
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    if not client.revoked:
        raise HTTPException(400, "Client is not revoked")
    
    # A new certificate (the old serial stays in the CRL)
    try:
        await ovpnpki.issue_client(instance, client, instance.cert_duration_days)
    except ovpnpki.PkiError as e:
        raise HTTPException(503, f"Failed to generate new certificate: {e}")
    new_expiry = client.cert_expiry

    # Update client record
    client.revoked = False
    client.revoked_at = None
    await db.commit()
    # madmind writes its CCD file again (static IP, remote LANs)
    await _apply(db, instance_id)
    
    return {
        "success": True,
        "message": "Client restored with new certificate",
        "new_expiry": new_expiry,
        "note": "Client must download the new configuration"
    }


@router.get("/instances/{instance_id}/clients/{client_name}/config")
async def get_client_config(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Download client .ovpn configuration."""
    # Get instance
    inst_result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = inst_result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Get client
    client_result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name) &
            (OvpnClient.revoked == False)
        )
    )
    client = client_result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found or revoked")
    
    # Determine endpoint
    endpoint = instance.endpoint or await get_public_ip_cached() or "YOUR_SERVER_IP"
    
    config = await _client_profile(instance, client, endpoint)
    
    return Response(
        content=config,
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": f"attachment; filename={client_name}.ovpn"}
    )


@router.get("/instances/{instance_id}/clients/{client_name}/qr")
async def get_client_qr(
    instance_id: str,
    client_name: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Get QR code for client config (limited use - config may be too large)."""
    # Note: OpenVPN configs are typically too large for QR codes
    # This provides a magic link QR instead
    
    # Get client
    client_result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name) &
            (OvpnClient.revoked == False)
        )
    )
    client = client_result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found or revoked")
    
    # A QR is only scannable if it carries an absolute URL, which means the
    # public download host has to be configured.
    from core.settings.models import SMTPSettings

    smtp_result = await db.execute(select(SMTPSettings).where(SMTPSettings.id == 1))
    smtp_settings = smtp_result.scalar_one_or_none()
    if not smtp_settings or not smtp_settings.public_download_url:
        raise HTTPException(
            400,
            "URL pubblico non configurato nelle impostazioni SMTP: il QR non sarebbe utilizzabile."
        )

    download_url = await delivery.new_link(db, client, smtp_settings.public_download_url)

    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(download_url)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    
    return Response(content=buffer.getvalue(), media_type="image/png")


@router.post("/instances/{instance_id}/clients/{client_name}/renew")
async def renew_client_cert(
    instance_id: str,
    client_name: str,
    data: CertRenewRequest = None,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """Renew client certificate."""
    # Get instance
    inst_result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = inst_result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    # Get client
    client_result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) &
            (OvpnClient.name == client_name)
        )
    )
    client = client_result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    days = data.duration_days if data and data.duration_days else instance.cert_duration_days
    
    # The old certificate revoked (new CRL), a new one made by madmind
    try:
        await ovpnpki.revoke(instance, client.cert_serial)
        await ovpnpki.issue_client(instance, client, days)
    except ovpnpki.PkiError as e:
        raise HTTPException(503, f"Failed to renew certificate: {e}")
    new_expiry = client.cert_expiry

    # Update client
    client.revoked = False
    client.revoked_at = None
    await db.commit()
    await _apply(db, instance_id)

    return {
        "success": True,
        "message": "Client certificate renewed",
        "new_expiry": new_expiry,
        "note": "Client must re-download configuration"
    }


# =========================================================================
# CONFIG SHARING (EMAIL + MAGIC TOKEN)
# =========================================================================

@router.post("/instances/{instance_id}/clients/{client_name}/send-config")
async def send_client_config_email(
    instance_id: str,
    client_name: str,
    data: SendConfigRequest,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.clients"))
):
    """
    Send client config via email with magic token link.
    The link stays usable until it expires; issuing a new one revokes the old.
    """
    # Get instance and client
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    result = await db.execute(
        select(OvpnClient).where(
            (OvpnClient.instance_id == instance_id) & (OvpnClient.name == client_name)
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    if client.revoked:
        raise HTTPException(400, "Cannot send config for revoked client")
    
    if client.suspended:
        raise HTTPException(400, SUSPENDED)
    try:
        await delivery.send_link(db, instance, client, data.email)
    except delivery.NotConfigured as e:
        raise HTTPException(400, str(e))
    except delivery.NotSent as e:
        raise HTTPException(500, str(e))
    return {"success": True, "message": f"Email inviata a {data.email}"}


async def _client_profile(instance: OvpnInstance, client: OvpnClient, endpoint: str) -> str:
    """The client's .ovpn, composed by madmind with its sealed key."""
    try:
        return await openvpn_service.generate_client_config(instance, client, endpoint)
    except ovpnpki.PkiError as e:
        logger.error(f"OpenVPN profile of {client.name!r}: {e}")
        raise HTTPException(503, "Profilo non disponibile: certificato del client non leggibile (ripristino senza "
                                 "passphrase o creato prima della 2.27?). Rinnovare il certificato del client.")


async def _validate_token(token: str, db: AsyncSession):
    """
    Validate magic token and return (magic_token, client, instance, error) tuple.
    If error is not None, it contains (title, message) for the error page.
    Usable until it expires — see send_client_config_email for why — but
    only MAGIC_TOKEN_GRACE_MINUTES from the first open on.
    """
    result = await db.execute(select(OvpnMagicToken).where(OvpnMagicToken.token == token))
    magic_token = result.scalar_one_or_none()
    
    if not magic_token:
        return None, None, None, ("Link non valido", "Questo link di download non esiste o è stato rimosso.")
    
    if magic_token.expires_at < utcnow():
        return None, None, None, ("Link scaduto", "Questo link di download è scaduto. Richiedi un nuovo link all'amministratore.")
    
    result = await db.execute(select(OvpnClient).where(OvpnClient.id == magic_token.client_id))
    client = result.scalar_one_or_none()
    if not client:
        return None, None, None, ("Client non trovato", "Il client associato a questo link non esiste più.")
    # A token minted before revocation would otherwise keep serving the config
    if client.revoked:
        return None, None, None, ("Certificato revocato", "Questo client è stato revocato. Contatta l'amministratore.")
    if client.suspended:
        return None, None, None, ("Accesso sospeso", "L'accesso a questa VPN è stato tolto. Contatta l'amministratore.")
    
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == client.instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        return None, None, None, ("Istanza non trovata", "L'istanza VPN associata non esiste più.")
    
    grace = utcnow() + timedelta(minutes=MAGIC_TOKEN_GRACE_MINUTES)
    if magic_token.expires_at > grace:
        magic_token.expires_at = grace
        db.add(magic_token)
        await db.commit()

    return magic_token, client, instance, None


@router.get("/download/{token}", response_class=HTMLResponse)
async def download_landing_page(
    token: str,
    db: AsyncSession = Depends(get_session)
):
    """
    Public landing page with setup instructions for OpenVPN.
    Shows mobile/desktop tabs with download buttons.
    """
    from pathlib import Path
    
    magic_token, client, instance, error = await _validate_token(token, db)
    
    # If error, show error page
    if error:
        error_template = Path(__file__).parent / "static" / "link_error.html"
        html_content = error_template.read_text(encoding="utf-8")
        html_content = html_content.replace("{title}", html.escape(error[0]))
        html_content = html_content.replace("{message}", html.escape(error[1]))
        return HTMLResponse(content=html_content, status_code=410)
    
    # Load and render template
    template_path = Path(__file__).parent / "static" / "download_page.html"
    html_content = template_path.read_text(encoding="utf-8")
    
    # Format expiry date
    expires_str = magic_token.expires_at.strftime("%d/%m/%Y alle %H:%M UTC")
    
    # Build URLs
    base_path = f"/api/modules/openvpn/download/{token}"
    
    html_content = html_content.replace("{client_name}", html.escape(client.name))
    html_content = html_content.replace("{expires_at}", html.escape(expires_str))
    html_content = html_content.replace("{download_url}", html.escape(f"{base_path}/file"))
    html_content = html_content.replace("{totp}", await _totp_card(db, instance, client))
    
    # it may show the secret of the one-time codes
    return HTMLResponse(content=html_content, headers={"Cache-Control": "no-store"})


async def _totp_card(db: AsyncSession, instance: OvpnInstance, client: OvpnClient) -> str:
    """How to set up the one-time codes, for a server that asks for them."""
    if not instance.require_totp or client.account_id is None:
        return ""
    shown = await identity.totp_enrolment(db, client.account_id)
    if shown is None:
        body = ('<p class="mb-0">Per collegarti servono nome utente, password e il codice della tua app di autenticazione, '
                "già configurata. Se non hai più l'app, contatta l'amministratore.</p>")
    else:
        body = ('<p>Per collegarti, oltre a nome utente e password, serve un codice temporaneo. Apri un\'app di '
                'autenticazione (Google Authenticator, Microsoft Authenticator, Aegis...) e inquadra il QR prima di '
                'collegarti. Dopo il primo collegamento il QR non viene più mostrato.</p>'
                f'<div class="text-center"><img src="data:image/png;base64,{shown["qr"]}" alt="QR" width="220" height="220">'
                f'<div class="mt-2 small">Oppure inserisci la chiave: <code id="totp-secret">{html.escape(shown["secret"])}</code>'
                "</div></div>")
    return ('<div class="card shadow-lg mb-4"><div class="card-body"><h4 class="mb-3"><i class="ti ti-shield-lock me-2"></i>'
            f"Codice temporaneo</h4>{body}</div></div>")


@router.get("/download/{token}/file")
async def download_config_file(
    token: str,
    db: AsyncSession = Depends(get_session)
):
    """
    Download the actual .ovpn file.
    Usable until the token expires — see send_client_config_email.
    """
    from pathlib import Path
    
    magic_token, client, instance, error = await _validate_token(token, db)
    
    # If error, show error page
    if error:
        error_template = Path(__file__).parent / "static" / "link_error.html"
        html_content = error_template.read_text(encoding="utf-8")
        html_content = html_content.replace("{title}", html.escape(error[0]))
        html_content = html_content.replace("{message}", html.escape(error[1]))
        return HTMLResponse(content=html_content, status_code=410)
    
    # Generate config
    endpoint = instance.endpoint or await get_public_ip_cached() or "YOUR_SERVER_IP"
    config = await _client_profile(instance, client, endpoint)
    
    return Response(
        content=config,
        media_type="text/plain",
        headers={"Content-Disposition": f"attachment; filename={client.name}.ovpn"}
    )


# =========================================================================
# GROUPS
# =========================================================================

@router.get("/instances/{instance_id}/groups", response_model=List[OvpnGroupRead])
async def list_groups(
    instance_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """List firewall groups for an instance."""
    result = await db.execute(
        select(OvpnGroup).where(OvpnGroup.instance_id == instance_id)
    )
    groups = result.scalars().all()
    
    # Sort by order field
    groups = sorted(groups, key=lambda g: g.order)
    
    response = []
    for group in groups:
        # Count members
        member_result = await db.execute(
            select(func.count()).select_from(OvpnGroupMember).where(
                OvpnGroupMember.group_id == group.id
            )
        )
        member_count = member_result.scalar() or 0
        
        # Count rules
        rule_result = await db.execute(
            select(func.count()).select_from(OvpnGroupRule).where(
                OvpnGroupRule.group_id == group.id
            )
        )
        rule_count = rule_result.scalar() or 0
        
        response.append(OvpnGroupRead(
            **group.model_dump(),
            member_count=member_count,
            rule_count=rule_count
        ))
    
    return response


@router.post("/instances/{instance_id}/groups", response_model=OvpnGroupRead, status_code=201)
async def create_group(
    instance_id: str,
    data: OvpnGroupCreate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Create a new firewall group."""
    # Verify instance exists
    inst_result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    if not inst_result.scalar_one_or_none():
        raise HTTPException(404, "Instance not found")
    
    # Generate group ID and sanitized name
    sanitized_name = re.sub(r'[^a-z0-9]', '', data.name.lower())
    group_id = f"{instance_id}_{sanitized_name}"
    
    # No truncation guard needed: chain names carry a hash of the full name
    # (naming.hashed_chain_name), so two groups sharing a prefix stay distinct.

    # Get next order value for this instance
    max_order_result = await db.execute(
        select(func.max(OvpnGroup.order)).where(OvpnGroup.instance_id == instance_id)
    )
    max_order = max_order_result.scalar() or 0
    next_order = max_order + 1
    
    group = OvpnGroup(
        id=group_id,
        instance_id=instance_id,
        name=data.name,
        description=data.description,
        order=next_order
    )
    db.add(group)
    await db.commit()
    
    return OvpnGroupRead(**group.model_dump(), member_count=0, rule_count=0)


@router.delete("/instances/{instance_id}/groups/{group_id}", status_code=204)
async def delete_group(
    instance_id: str,
    group_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Delete a firewall group."""
    result = await db.execute(
        select(OvpnGroup).where((OvpnGroup.id == group_id) & (OvpnGroup.instance_id == instance_id))
    )
    group = result.scalar_one_or_none()
    if not group:
        raise HTTPException(404, "Group not found")
    
    await db.delete(group)
    await db.commit()
    await identity.forget(db, "openvpn", instance_id, role=group_id)


class GroupOrderUpdate(SQLModel):
    """Schema for updating group order."""
    group_id: str
    order: int


@router.put("/instances/{instance_id}/groups/order")
async def reorder_groups(
    instance_id: str,
    orders: List[GroupOrderUpdate],
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Update group order for an instance. Lower order = evaluated first."""
    for item in orders:
        result = await db.execute(
            select(OvpnGroup).where(
                (OvpnGroup.id == item.group_id) & (OvpnGroup.instance_id == instance_id)
            )
        )
        group = result.scalar_one_or_none()
        if group:
            group.order = item.order
    await db.commit()
    return {"status": "ok"}


# =========================================================================
# MEMBERS
# =========================================================================

@router.get("/instances/{instance_id}/groups/{group_id}/members", response_model=List[OvpnGroupMemberRead])
async def list_members(
    instance_id: str,
    group_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """List members of a group."""
    result = await db.execute(
        select(OvpnGroupMember, OvpnClient)
        .join(OvpnClient, OvpnGroupMember.client_id == OvpnClient.id)
        .where(OvpnGroupMember.group_id == group_id)
    )
    return [
        OvpnGroupMemberRead(client_id=m.client_id, client_name=c.name, client_ip=c.allocated_ip, managed=m.managed)
        for m, c in result.all()
    ]


@router.post("/instances/{instance_id}/groups/{group_id}/members", status_code=201)
async def add_member(
    instance_id: str,
    group_id: str,
    client_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Add a client to a group."""
    import uuid as uuid_mod
    
    # Verify group exists
    group_result = await db.execute(select(OvpnGroup).where(OvpnGroup.id == group_id))
    group = group_result.scalar_one_or_none()
    if not group:
        raise HTTPException(404, "Group not found")
    
    # Verify client exists
    client_result = await db.execute(
        select(OvpnClient).where(OvpnClient.id == uuid_mod.UUID(client_id))
    )
    client = client_result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, "Client not found")
    
    # Check if already member
    existing = await db.execute(
        select(OvpnGroupMember).where(
            (OvpnGroupMember.group_id == group_id) &
            (OvpnGroupMember.client_id == uuid_mod.UUID(client_id))
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(400, "Client already in group")
    
    member = OvpnGroupMember(group_id=group_id, client_id=uuid_mod.UUID(client_id))
    db.add(member)
    await db.commit()
    return {"success": True}


@router.delete("/instances/{instance_id}/groups/{group_id}/members/{client_id}", status_code=204)
async def remove_member(
    instance_id: str,
    group_id: str,
    client_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Remove a client from a group."""
    import uuid as uuid_mod
    
    result = await db.execute(
        select(OvpnGroupMember).where(
            (OvpnGroupMember.group_id == group_id) &
            (OvpnGroupMember.client_id == uuid_mod.UUID(client_id))
        )
    )
    member = result.scalar_one_or_none()
    if not member:
        raise HTTPException(404, "Member not found")
    if member.managed:
        raise HTTPException(409, "Viene da un profilo di accesso: si cambia lì o nel gruppo della directory")
    
    await db.delete(member)
    await db.commit()


# =========================================================================
# RULES
# =========================================================================

@router.get("/instances/{instance_id}/groups/{group_id}/rules", response_model=List[OvpnGroupRuleRead])
async def list_rules(
    instance_id: str,
    group_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.view"))
):
    """List rules for a group."""
    result = await db.execute(
        select(OvpnGroupRule)
        .where(OvpnGroupRule.group_id == group_id)
        .order_by(OvpnGroupRule.order)
    )
    return [OvpnGroupRuleRead(**r.model_dump()) for r in result.scalars().all()]


@router.post("/instances/{instance_id}/groups/{group_id}/rules", response_model=OvpnGroupRuleRead, status_code=201)
async def create_rule(
    instance_id: str,
    group_id: str,
    data: OvpnGroupRuleCreate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Create a new firewall rule."""
    # Verify group exists
    group_result = await db.execute(select(OvpnGroup).where(OvpnGroup.id == group_id))
    if not group_result.scalar_one_or_none():
        raise HTTPException(404, "Group not found")
    
    # Get max order
    max_order_result = await db.execute(
        select(func.max(OvpnGroupRule.order)).where(OvpnGroupRule.group_id == group_id)
    )
    max_order = max_order_result.scalar() or 0
    
    rule = OvpnGroupRule(
        group_id=group_id,
        action=data.action,
        protocol=data.protocol,
        port=data.port,
        destination=data.destination,
        description=data.description,
        order=max_order + 1
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return OvpnGroupRuleRead(**rule.model_dump())


@router.patch("/instances/{instance_id}/groups/{group_id}/rules/{rule_id}", response_model=OvpnGroupRuleRead)
async def update_rule(
    instance_id: str,
    group_id: str,
    rule_id: str,
    data: OvpnGroupRuleUpdate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Update a firewall rule."""
    import uuid as uuid_mod
    
    result = await db.execute(
        select(OvpnGroupRule).where(OvpnGroupRule.id == uuid_mod.UUID(rule_id))
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Rule not found")
    
    for key, value in data.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(rule, key, value)
    
    await db.commit()
    await db.refresh(rule)
    return OvpnGroupRuleRead(**rule.model_dump())


@router.delete("/instances/{instance_id}/groups/{group_id}/rules/{rule_id}", status_code=204)
async def delete_rule(
    instance_id: str,
    group_id: str,
    rule_id: str,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Delete a firewall rule."""
    import uuid as uuid_mod
    
    result = await db.execute(
        select(OvpnGroupRule).where(OvpnGroupRule.id == uuid_mod.UUID(rule_id))
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Rule not found")
    
    await db.delete(rule)
    await db.commit()


@router.put("/instances/{instance_id}/groups/{group_id}/rules/order")
async def reorder_rules(
    instance_id: str,
    group_id: str,
    orders: List[RuleOrderUpdate],
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.groups"))
):
    """Update rule order."""
    for order_update in orders:
        result = await db.execute(
            select(OvpnGroupRule).where(OvpnGroupRule.id == order_update.id)
        )
        rule = result.scalar_one_or_none()
        if rule:
            rule.order = order_update.order
    
    await db.commit()
    return {"success": True}


# =========================================================================
# FIREWALL POLICY
# =========================================================================

@router.patch("/instances/{instance_id}/firewall-policy")
async def update_firewall_policy(
    instance_id: str,
    data: FirewallPolicyUpdate,
    db: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("openvpn.manage"))
):
    """Update instance default firewall policy."""
    result = await db.execute(select(OvpnInstance).where(OvpnInstance.id == instance_id))
    instance = result.scalar_one_or_none()
    if not instance:
        raise HTTPException(404, "Instance not found")
    
    if data.policy not in ["ACCEPT", "DROP"]:
        raise HTTPException(400, "Invalid policy")
    
    instance.firewall_default_policy = data.policy
    await db.commit()
    return {"success": True, "policy": data.policy}
