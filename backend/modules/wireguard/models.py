"""
WireGuard Module - Database Models

SQLModel tables for WireGuard instances, clients, groups, and rules.
"""
import re
import ipaddress
from typing import Optional, List, Dict
from datetime import datetime
from sqlmodel import Field, SQLModel, Relationship, JSON, Column
from core.validation import ModuleRuleValidators, VpnInstanceValidators, check_client_name, ip_csv, ip_network
from sqlalchemy import Text
from pydantic import field_validator
import uuid
from core.timeutil import utcnow


def validate_allowed_ips(value: Optional[str]) -> Optional[str]:
    """Validate a WireGuard AllowedIPs string: comma-separated CIDRs.

    Both families are accepted (a config normally carries ::/0 alongside
    0.0.0.0/0) and each entry is normalized, so "10.10.0.5/24" is stored as
    "10.10.0.0/24" and a bare address as /32. An empty value is left as-is:
    the routers read it as "remove the override / keep the default".

    These strings drive both the generated .conf and the per-client NAT chain
    (hooks/firewall_ir.py), where an unparsable entry used to fail silently.
    """
    if value is None:
        return None
    if not value.strip():
        return value

    normalized = []
    for entry in value.split(','):
        entry = entry.strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ValueError(f"'{entry}' non è una rete CIDR valida (es. 10.0.0.0/24, 0.0.0.0/0)")
        if str(net) not in normalized:
            normalized.append(str(net))
    if not normalized:
        raise ValueError("AllowedIPs non contiene alcuna rete valida")
    return ", ".join(normalized)


class WgInstance(SQLModel, table=True):
    """WireGuard VPN server/client instance."""
    __tablename__ = "wg_instance"

    id: str = Field(primary_key=True)
    name: str = Field(max_length=100)
    # Server-only: listen port (Optional for client instances). Uniqueness enforced
    # only for direction='server' via partial unique index in migration.
    port: Optional[int] = Field(default=None)
    # Server-only: VPN subnet (Optional for client instances).
    subnet: Optional[str] = Field(default=None, max_length=50)
    interface: str = Field(unique=True, max_length=20)

    # Direction: 'server' (default, legacy) or 'client' (LAN gateway to upstream peer)
    direction: str = Field(default="server", max_length=10)

    private_key: str
    public_key: str

    tunnel_mode: str = Field(default="full")
    routes: List[Dict] = Field(default=[], sa_column=Column(JSON))
    dns_servers: List[str] = Field(default=["8.8.8.8", "1.1.1.1"], sa_column=Column(JSON))
    default_allowed_ips: str = Field(default="0.0.0.0/0, ::/0")  # Default routes for clients
    firewall_default_policy: str = Field(default="ACCEPT")
    # Server-only: enable bidirectional LAN<->VPN routing without MASQUERADE
    site_to_site: bool = Field(default=False)
    site_to_site_lans: List[str] = Field(default=[], sa_column=Column(JSON))
    # Server-only: NAT of the VPN traffic towards the internal networks too, not
    # just the WAN. None = row from before 2.32.0, settled at startup/restore
    nat_lan: Optional[bool] = Field(default=None)
    status: str = Field(default="stopped")
    # Desired runtime state (persisted). True = should be UP; restored on app startup.
    enabled: bool = Field(default=False)

    # Public endpoint for client configs (IP or domain)
    # If empty, will auto-detect public IP
    endpoint: Optional[str] = Field(default=None, max_length=255)

    # Client-mode fields (direction='client')
    upstream_endpoint: Optional[str] = Field(default=None, max_length=255)
    upstream_public_key: Optional[str] = Field(default=None, max_length=255)
    upstream_preshared_key: Optional[str] = Field(default=None, max_length=255)
    upstream_allowed_ips: Optional[str] = Field(default=None, max_length=500)
    persistent_keepalive: int = Field(default=25)
    imported_config: Optional[str] = Field(default=None, sa_column=Column(Text))
    client_lan_interfaces: List[str] = Field(default=[], sa_column=Column(JSON))
    upstream_status: str = Field(default="unknown", max_length=20)
    upstream_last_handshake: Optional[datetime] = None
    auto_restart: bool = Field(default=True)

    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    
    clients: List["WgClient"] = Relationship(
        back_populates="instance",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    groups: List["WgGroup"] = Relationship(
        back_populates="instance",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class WgClient(SQLModel, table=True):
    """WireGuard VPN client peer."""
    __tablename__ = "wg_client"
    
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    instance_id: str = Field(foreign_key="wg_instance.id", index=True)
    name: str = Field(max_length=100)
    
    private_key: str
    public_key: str
    preshared_key: str
    allocated_ip: str = Field(max_length=50)
    
    # Per-client overrides (NULL = use instance defaults)
    allowed_ips: Optional[str] = Field(default=None, max_length=500)
    dns: Optional[str] = Field(default=None, max_length=255)

    # Site-to-site: LANs reachable behind this specific client
    remote_lans: List[str] = Field(default=[], sa_column=Column(JSON))

    created_at: datetime = Field(default_factory=utcnow)
    last_handshake: Optional[datetime] = None

    instance: "WgInstance" = Relationship(back_populates="clients")
    group_links: List["WgGroupMember"] = Relationship(
        back_populates="client",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class WgGroup(SQLModel, table=True):
    """Firewall group for WireGuard clients."""
    __tablename__ = "wg_group"
    
    id: str = Field(primary_key=True)
    instance_id: str = Field(foreign_key="wg_instance.id", index=True)
    name: str = Field(max_length=100)
    description: str = Field(default="", max_length=500)
    order: int = Field(default=0)  # Lower = evaluated first
    
    instance: "WgInstance" = Relationship(back_populates="groups")
    client_links: List["WgGroupMember"] = Relationship(
        back_populates="group",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    rules: List["WgGroupRule"] = Relationship(
        back_populates="group",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class WgGroupMember(SQLModel, table=True):
    """Junction table for groups and clients."""
    __tablename__ = "wg_group_member"
    
    group_id: str = Field(foreign_key="wg_group.id", primary_key=True)
    client_id: uuid.UUID = Field(foreign_key="wg_client.id", primary_key=True)
    
    group: "WgGroup" = Relationship(back_populates="client_links")
    client: "WgClient" = Relationship(back_populates="group_links")


class WgGroupRule(SQLModel, table=True):
    """Firewall rule for a group."""
    __tablename__ = "wg_group_rule"
    
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    group_id: str = Field(foreign_key="wg_group.id", index=True)
    
    action: str
    protocol: str
    port: Optional[str] = None
    destination: str
    description: str = Field(default="", max_length=255)
    order: int = Field(default=0)
    
    group: "WgGroup" = Relationship(back_populates="rules")


class WgMagicToken(SQLModel, table=True):
    """
    Temporary token for client config sharing.

    Valid until it expires and usable more than once: the landing page, the QR
    and the file download are separate requests, so no single one of them means
    "the user has the config". Issuing a new token for a client revokes the
    previous one.
    """
    __tablename__ = "wg_magic_token"
    
    token: str = Field(primary_key=True)
    client_id: uuid.UUID = Field(foreign_key="wg_client.id", index=True)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime


# --- Pydantic Schemas ---

class WgInstanceCreate(VpnInstanceValidators):
    name: str
    port: int
    subnet: str
    tunnel_mode: str = "full"
    routes: List[Dict] = []
    dns_servers: List[str] = ["8.8.8.8", "1.1.1.1"]
    default_allowed_ips: str = "0.0.0.0/0, ::/0"  # Default routes for clients
    endpoint: Optional[str] = None  # Public IP/domain for client configs
    nat_lan: bool = False

    @field_validator('default_allowed_ips')
    @classmethod
    def _validate_default_allowed_ips(cls, v: Optional[str]) -> Optional[str]:
        return validate_allowed_ips(v)


class WgInstanceRead(SQLModel):
    id: str
    name: str
    port: Optional[int] = None
    subnet: Optional[str] = None
    interface: str
    public_key: str
    direction: str = "server"
    tunnel_mode: str
    routes: List[Dict]
    dns_servers: List[str]
    default_allowed_ips: Optional[str] = None
    firewall_default_policy: str
    site_to_site: bool = False
    site_to_site_lans: List[str] = []
    nat_lan: Optional[bool] = None
    status: str
    endpoint: Optional[str] = None
    client_count: int = 0
    # Client-mode fields
    upstream_endpoint: Optional[str] = None
    upstream_public_key: Optional[str] = None
    upstream_allowed_ips: Optional[str] = None
    persistent_keepalive: int = 25
    client_lan_interfaces: List[str] = []
    upstream_status: str = "unknown"
    upstream_last_handshake: Optional[datetime] = None
    auto_restart: bool = True


class WgSiteToSiteUpdate(SQLModel):
    """Toggle and configure server-mode site-to-site (NAT-exempt) routing."""
    enabled: bool
    lans: List[str] = []  # LAN CIDRs participating in site-to-site


class WgImportRequest(SQLModel):
    """Import an upstream wg .conf as a CLIENT-mode instance."""
    id: str
    name: str
    config_text: str  # raw wg .conf contents
    client_lan_interfaces: List[str] = []
    tunnel_mode: str = "full"  # 'full' or 'split'
    auto_restart: bool = True


class WgClientCreate(SQLModel):
    name: str
    allowed_ips: Optional[str] = None
    dns: Optional[str] = None
    group_id: Optional[str] = None
    remote_lans: List[str] = []

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: str) -> str:
        # fullmatch: '$' alone let a trailing newline into the configs
        return check_client_name(v)

    @field_validator('dns', mode='before')
    @classmethod
    def _validate_dns(cls, v):
        # Written as the client's DNS = line: a newline there adds PostUp
        return v if v in (None, "") else ip_csv(v, "dns")

    @field_validator('remote_lans', mode='before')
    @classmethod
    def _validate_remote_lans(cls, v):
        return [ip_network(c, "remote_lans", version=4) for c in (v or [])]

    @field_validator('allowed_ips')
    @classmethod
    def _validate_allowed_ips(cls, v: Optional[str]) -> Optional[str]:
        return validate_allowed_ips(v)


class WgClientRead(SQLModel):
    id: uuid.UUID
    name: str
    allocated_ip: str
    public_key: str
    created_at: datetime
    last_handshake: Optional[datetime]
    # Per-client overrides
    allowed_ips: Optional[str] = None
    dns: Optional[str] = None
    remote_lans: List[str] = []
    # Computed effective values (client override ?? instance default)
    effective_allowed_ips: Optional[str] = None
    effective_dns: Optional[str] = None
    has_overrides: bool = False
    # Live status fields (from wg show)
    is_connected: Optional[bool] = None
    last_seen: Optional[str] = None
    rx_bytes: Optional[int] = None
    tx_bytes: Optional[int] = None
    endpoint: Optional[str] = None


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


class WgGroupCreate(SQLModel):
    name: str
    description: str = ""

    @field_validator("description")
    @classmethod
    def _v_description(cls, v):
        return _validate_group_description(v)


class WgGroupRead(SQLModel):
    id: str
    instance_id: str
    name: str
    description: str
    order: int = 0
    member_count: int = 0
    rule_count: int = 0


class WgGroupMemberRead(SQLModel):
    client_id: uuid.UUID
    client_name: str
    client_ip: str


# --- Rule Schemas ---

class WgGroupRuleCreate(ModuleRuleValidators):
    action: str  # ACCEPT, DROP
    protocol: str  # tcp, udp, icmp, all
    port: Optional[str] = None
    destination: str
    description: str = ""


class WgGroupRuleRead(SQLModel):
    id: uuid.UUID
    action: str
    protocol: str
    port: Optional[str]
    destination: str
    description: str
    order: int


class WgGroupRuleUpdate(ModuleRuleValidators):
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


class WgRoutingUpdate(VpnInstanceValidators):
    """Schema for updating instance routing mode."""
    tunnel_mode: str  # "full" or "split"
    routes: List[Dict] = []  # Required when tunnel_mode is "split"
    dns_servers: Optional[List[str]] = None  # Optional DNS update


class WgInstanceDefaultsUpdate(VpnInstanceValidators):
    """Schema for updating instance default client settings."""
    default_allowed_ips: Optional[str] = None  # Default routes for clients
    dns_servers: Optional[List[str]] = None  # Default DNS for clients

    @field_validator('default_allowed_ips')
    @classmethod
    def _validate_default_allowed_ips(cls, v: Optional[str]) -> Optional[str]:
        return validate_allowed_ips(v)


class WgClientUpdate(SQLModel):
    """Schema for updating per-client overrides."""
    allowed_ips: Optional[str] = None  # Override routes (NULL = use instance default)
    dns: Optional[str] = None  # Override DNS (NULL = use instance default)

    @field_validator('dns', mode='before')
    @classmethod
    def _validate_dns(cls, v):
        return v if v in (None, "") else ip_csv(v, "dns")

    @field_validator('allowed_ips')
    @classmethod
    def _validate_allowed_ips(cls, v: Optional[str]) -> Optional[str]:
        return validate_allowed_ips(v)
