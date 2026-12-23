"""
OpenVPN Module - Database Models

SQLModel tables for OpenVPN instances, clients, groups, and rules.
Includes PKI certificate tracking and CCD for static IP assignment.
"""
import re
from typing import Optional, List, Dict
from datetime import datetime
from sqlmodel import Field, SQLModel, Relationship, JSON, Column
from core import validation
from core.identity.models import AccountRead, ImportRequest
from core.validation import ModuleRuleValidators, VpnInstanceValidators, check_client_name
from sqlalchemy import Text
from pydantic import field_validator
import uuid
from core.timeutil import utcnow


class OvpnInstance(SQLModel, table=True):
    """OpenVPN server/client instance with PKI."""
    __tablename__ = "ovpn_instance"

    id: str = Field(primary_key=True)  # e.g., "office", "remote"
    name: str = Field(max_length=100)
    # Server-only: listen port (Optional for client instances). Uniqueness enforced
    # only for direction='server' via partial unique index in migration.
    port: Optional[int] = Field(default=None)
    protocol: str = Field(default="udp", max_length=10)  # "udp" or "tcp"
    # Server-only: VPN subnet (Optional for client instances).
    subnet: Optional[str] = Field(default=None, max_length=50)  # e.g., "10.8.0.0/24"
    interface: str = Field(unique=True, max_length=20)  # e.g., "tun0"

    # Direction: 'server' (default, legacy) or 'client' (LAN gateway to upstream)
    direction: str = Field(default="server", max_length=10)

    # Configuration
    tunnel_mode: str = Field(default="full")  # "full" or "split"
    routes: List[Dict] = Field(default=[], sa_column=Column(JSON))
    dns_servers: List[str] = Field(default=["8.8.8.8", "1.1.1.1"], sa_column=Column(JSON))

    # Encryption settings
    cipher: str = Field(default="AES-256-GCM", max_length=50)
    auth: str = Field(default="SHA256", max_length=20)  # HMAC algorithm
    tls_version_min: str = Field(default="1.2", max_length=10)

    # PKI (2.27.0): made by madmind; certificates and CRL as PEM, keys sealed
    # (core.vault: ovpn_ca_key, ovpn_server_key, ovpn_tls_server)
    ca_cert_expiry: Optional[datetime] = None
    server_cert_expiry: Optional[datetime] = None
    cert_duration_days: int = Field(default=3650)  # Default 10 years
    ca_cert: Optional[str] = Field(default=None, sa_column=Column(Text))
    ca_key: Optional[str] = Field(default=None, sa_column=Column(Text))
    server_cert: Optional[str] = Field(default=None, sa_column=Column(Text))
    server_key: Optional[str] = Field(default=None, sa_column=Column(Text))
    server_serial: Optional[str] = Field(default=None, max_length=64)
    tls_server_key: Optional[str] = Field(default=None, sa_column=Column(Text))
    crl: Optional[str] = Field(default=None, sa_column=Column(Text))
    crl_next_update: Optional[datetime] = None
    crl_number: int = Field(default=0)
    # [{"serial": hex, "revoked_at": unix seconds}], kept in every new CRL
    revoked_serials: List[Dict] = Field(default=[], sa_column=Column(JSON))

    # Firewall
    firewall_default_policy: str = Field(default="ACCEPT")
    # Server-only: enable bidirectional LAN<->VPN routing without MASQUERADE
    site_to_site: bool = Field(default=False)
    site_to_site_lans: List[str] = Field(default=[], sa_column=Column(JSON))
    # Server-only: NAT of the VPN traffic towards the internal networks too, not
    # just the WAN. None = row from before 2.32.0, settled at startup/restore
    nat_lan: Optional[bool] = Field(default=None)

    # Server-only: who may connect. "cert" = whoever has a client's certificate;
    # "cert_password" = also the password of the account the client belongs to
    auth_mode: str = Field(default="cert", max_length=20)
    # and the one-time code of that account (only with "cert_password")
    require_totp: bool = Field(default=False)

    # Status
    status: str = Field(default="stopped")  # "stopped", "running"
    # Desired runtime state (persisted). True = should be UP; restored on app startup.
    enabled: bool = Field(default=False)
    endpoint: Optional[str] = Field(default=None, max_length=255)

    # Client-mode fields (direction='client')
    upstream_endpoint: Optional[str] = Field(default=None, max_length=255)
    upstream_protocol: Optional[str] = Field(default=None, max_length=10)
    imported_config: Optional[str] = Field(default=None, sa_column=Column(Text))
    client_lan_interfaces: List[str] = Field(default=[], sa_column=Column(JSON))
    upstream_status: str = Field(default="unknown", max_length=20)
    upstream_last_handshake: Optional[datetime] = None
    auto_restart: bool = Field(default=True)
    auth_user_pass_required: bool = Field(default=False)
    auth_username: Optional[str] = Field(default=None, max_length=255)
    # sealed by madmind (core.vault, 2.26.0): longer than the password
    auth_password: Optional[str] = Field(default=None, sa_column=Column(Text))

    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    
    # Relationships
    clients: List["OvpnClient"] = Relationship(
        back_populates="instance",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    groups: List["OvpnGroup"] = Relationship(
        back_populates="instance",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class OvpnClient(SQLModel, table=True):
    """OpenVPN client with certificate tracking."""
    __tablename__ = "ovpn_client"
    
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    instance_id: str = Field(foreign_key="ovpn_instance.id", index=True)
    name: str = Field(max_length=100)
    
    # Static IP (assigned via CCD)
    allocated_ip: str = Field(max_length=50)
    
    # Certificate tracking
    cert_expiry: Optional[datetime] = None
    cert_fingerprint: Optional[str] = Field(default=None, max_length=100)
    # 2.27.0: the certificate (PEM) and its key sealed by madmind (ovpn_client_key)
    cert: Optional[str] = Field(default=None, sa_column=Column(Text))
    key: Optional[str] = Field(default=None, sa_column=Column(Text))
    cert_serial: Optional[str] = Field(default=None, max_length=64)
    
    # Site-to-site: LANs reachable behind this specific client
    remote_lans: List[str] = Field(default=[], sa_column=Column(JSON))

    # Whose client this is (core.identity account; no foreign key: core table)
    account_id: Optional[uuid.UUID] = Field(default=None, index=True)
    # Follows the core's access profiles (access.py); suspended = the person is
    # no longer given this server
    managed: bool = Field(default=False)
    suspended: bool = Field(default=False)

    # Status
    revoked: bool = Field(default=False)
    revoked_at: Optional[datetime] = None

    created_at: datetime = Field(default_factory=utcnow)
    last_connection: Optional[datetime] = None

    # Relationships
    instance: "OvpnInstance" = Relationship(back_populates="clients")
    group_links: List["OvpnGroupMember"] = Relationship(
        back_populates="client",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class OvpnGroup(SQLModel, table=True):
    """Firewall group for OpenVPN clients."""
    __tablename__ = "ovpn_group"
    
    id: str = Field(primary_key=True)
    instance_id: str = Field(foreign_key="ovpn_instance.id", index=True)
    name: str = Field(max_length=100)
    description: str = Field(default="", max_length=500)
    order: int = Field(default=0)  # Lower = evaluated first
    
    # Relationships
    instance: "OvpnInstance" = Relationship(back_populates="groups")
    client_links: List["OvpnGroupMember"] = Relationship(
        back_populates="group",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    rules: List["OvpnGroupRule"] = Relationship(
        back_populates="group",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class OvpnGroupMember(SQLModel, table=True):
    """Junction table for groups and clients."""
    __tablename__ = "ovpn_group_member"
    
    group_id: str = Field(foreign_key="ovpn_group.id", primary_key=True)
    client_id: uuid.UUID = Field(foreign_key="ovpn_client.id", primary_key=True)
    managed: bool = Field(default=False)  # from an access profile, not by hand
    
    group: "OvpnGroup" = Relationship(back_populates="client_links")
    client: "OvpnClient" = Relationship(back_populates="group_links")


class OvpnGroupRule(SQLModel, table=True):
    """Firewall rule for a group."""
    __tablename__ = "ovpn_group_rule"
    
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    group_id: str = Field(foreign_key="ovpn_group.id", index=True)
    
    action: str  # ACCEPT, DROP
    protocol: str  # tcp, udp, icmp, all
    port: Optional[str] = None
    destination: str
    description: str = Field(default="", max_length=255)
    order: int = Field(default=0)
    
    group: "OvpnGroup" = Relationship(back_populates="rules")


class OvpnMagicToken(SQLModel, table=True):
    """
    Temporary token for client config sharing.

    Valid until it expires and usable more than once: the landing page, the QR
    and the file download are separate requests, so no single one of them means
    "the user has the config". Issuing a new token for a client revokes the
    previous one.
    """
    __tablename__ = "ovpn_magic_token"
    
    token: str = Field(primary_key=True)
    client_id: uuid.UUID = Field(foreign_key="ovpn_client.id", index=True)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime


# --- Pydantic Schemas ---

class OvpnInstanceCreate(VpnInstanceValidators):
    name: str
    port: int
    protocol: str = "udp"
    subnet: str
    tunnel_mode: str = "full"
    routes: List[Dict] = []
    dns_servers: List[str] = ["8.8.8.8", "1.1.1.1"]
    cipher: str = "AES-256-GCM"
    cert_duration_days: int = 3650
    endpoint: Optional[str] = None
    nat_lan: bool = False


class OvpnInstanceRead(SQLModel):
    id: str
    name: str
    port: Optional[int] = None
    protocol: str
    subnet: Optional[str] = None
    interface: str
    direction: str = "server"
    tunnel_mode: str
    routes: List[Dict]
    dns_servers: List[str]
    cipher: str
    auth: str
    firewall_default_policy: str
    site_to_site: bool = False
    site_to_site_lans: List[str] = []
    nat_lan: Optional[bool] = None
    auth_mode: str = "cert"
    require_totp: bool = False
    status: str
    endpoint: Optional[str] = None
    ca_cert_expiry: Optional[datetime] = None
    server_cert_expiry: Optional[datetime] = None
    client_count: int = 0
    # Client-mode fields
    upstream_endpoint: Optional[str] = None
    upstream_protocol: Optional[str] = None
    client_lan_interfaces: List[str] = []
    upstream_status: str = "unknown"
    upstream_last_handshake: Optional[datetime] = None
    auto_restart: bool = True
    auth_user_pass_required: bool = False


class OvpnSiteToSiteUpdate(SQLModel):
    """Toggle and configure server-mode site-to-site (NAT-exempt) routing."""
    enabled: bool
    lans: List[str] = []  # LAN CIDRs participating in site-to-site


class OvpnImportRequest(SQLModel):
    """Import an upstream .ovpn as a CLIENT-mode instance."""
    id: str  # short slug, primary key
    name: str
    config_text: str  # raw .ovpn contents
    client_lan_interfaces: List[str] = []
    tunnel_mode: str = "full"  # 'full' or 'split'
    auth_username: Optional[str] = None
    auth_password: Optional[str] = None
    auto_restart: bool = True


class OvpnClientCreate(SQLModel):
    name: str
    cert_duration_days: Optional[int] = None
    group_id: Optional[str] = None
    remote_lans: List[str] = []
    account_id: Optional[uuid.UUID] = None

    @field_validator('name', mode='before')
    @classmethod
    def v_name(cls, v):
        return check_client_name(v)

    @field_validator('remote_lans', mode='before')
    @classmethod
    def v_remote_lans(cls, v):
        return [validation.ip_network(c, "remote_lans", version=4) for c in (v or [])]


class OvpnClientAccount(SQLModel):
    """Whose client it is, or nobody's."""
    account_id: Optional[uuid.UUID] = None


class OvpnClientsFromDirectory(ImportRequest):
    """People picked in the directory: an account and a client each."""
    group_id: Optional[str] = None


class OvpnClientRead(SQLModel):
    id: uuid.UUID
    name: str
    allocated_ip: str
    cert_expiry: Optional[datetime]
    cert_days_remaining: Optional[int] = None
    revoked: bool
    created_at: datetime
    last_connection: Optional[datetime]
    remote_lans: List[str] = []
    account: Optional[AccountRead] = None
    managed: bool = False
    suspended: bool = False
    # Live status fields (from management interface)
    is_connected: Optional[bool] = None
    bytes_received: Optional[int] = None
    bytes_sent: Optional[int] = None
    connected_since: Optional[datetime] = None


# --- Group Schemas ---

class SendConfigRequest(SQLModel):
    """Request schema for sending client config via email."""
    email: str

    @field_validator("email")
    @classmethod
    def _validate_email(cls, v: str) -> str:
        if not re.match(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', v) or '\n' in v or '\r' in v:
            raise ValueError("Invalid email address")
        return v


def _validate_group_description(v):
    """Reject control characters and over-long group descriptions. The
    description is also HTML-escaped on render; this is defence in depth."""
    v = v or ""
    if len(v) > 500:
        raise ValueError("Descrizione troppo lunga (massimo 500 caratteri)")
    if any(ord(c) < 32 and c not in "\t" for c in v):
        raise ValueError("La descrizione contiene caratteri di controllo non ammessi")
    return v


class OvpnGroupCreate(SQLModel):
    name: str
    description: str = ""

    @field_validator("description")
    @classmethod
    def _v_description(cls, v):
        return _validate_group_description(v)


class OvpnGroupRead(SQLModel):
    id: str
    instance_id: str
    name: str
    description: str
    order: int = 0
    member_count: int = 0
    rule_count: int = 0


class OvpnGroupMemberRead(SQLModel):
    client_id: uuid.UUID
    client_name: str
    client_ip: str
    managed: bool = False


# --- Rule Schemas ---

class OvpnGroupRuleCreate(ModuleRuleValidators):
    action: str  # ACCEPT, DROP
    protocol: str  # tcp, udp, icmp, all
    port: Optional[str] = None
    destination: str
    description: str = ""


class OvpnGroupRuleRead(SQLModel):
    id: uuid.UUID
    action: str
    protocol: str
    port: Optional[str]
    destination: str
    description: str
    order: int


class OvpnGroupRuleUpdate(ModuleRuleValidators):
    action: Optional[str] = None
    protocol: Optional[str] = None
    port: Optional[str] = None
    destination: Optional[str] = None
    description: Optional[str] = None


class RuleOrderUpdate(SQLModel):
    id: uuid.UUID
    order: int


class FirewallPolicyUpdate(SQLModel):
    policy: str  # ACCEPT or DROP


class OvpnRoutingUpdate(VpnInstanceValidators):
    """Schema for updating instance routing mode."""
    tunnel_mode: str  # "full" or "split"
    routes: List[Dict] = []  # Required when tunnel_mode is "split"
    dns_servers: Optional[List[str]] = None


# --- PKI Schemas ---

class PKIStatusRead(SQLModel):
    """PKI status for an instance."""
    ca_expiry: Optional[datetime] = None
    ca_days_remaining: Optional[int] = None
    server_cert_expiry: Optional[datetime] = None
    server_cert_days_remaining: Optional[int] = None
    crl_last_update: Optional[datetime] = None
    revoked_clients_count: int = 0


class CertRenewRequest(SQLModel):
    """Request to renew a certificate."""
    duration_days: Optional[int] = None  # Use default if not specified
