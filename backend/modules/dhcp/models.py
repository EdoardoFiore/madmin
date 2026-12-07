"""
DHCP Module - Database Models

SQLModel tables for DHCP subnets, hosts (reservations), and options.
Pydantic schemas for API request/response validation.
"""
import re
from typing import Optional, List
from datetime import datetime
from sqlmodel import Field, SQLModel, Relationship, Column, JSON
from pydantic import field_validator, model_validator
import uuid

from core import validation
from core.timeutil import utcnow


# --- Database Tables ---

class DhcpSubnet(SQLModel, table=True):
    """DHCP subnet/scope definition."""
    __tablename__ = "dhcp_subnet"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    name: str = Field(max_length=100)
    network: str = Field(max_length=50)          # e.g. "192.168.1.0/24"
    range_start: str = Field(max_length=50)      # e.g. "192.168.1.100"
    range_end: str = Field(max_length=50)        # e.g. "192.168.1.200"
    gateway: str = Field(max_length=50)          # option routers
    dns_servers: str = Field(max_length=255, default="8.8.8.8, 1.1.1.1")  # option domain-name-servers
    domain_name: Optional[str] = Field(default=None, max_length=255)
    interface: str = Field(max_length=50)        # NIC to bind (e.g. "eth0")
    lease_time: int = Field(default=86400)       # Kea valid-lifetime, seconds
    max_lease_time: int = Field(default=172800)  # Kea max-valid-lifetime
    enabled: bool = Field(default=True)
    managed: bool = Field(default=False)         # managed LAN subnet — protected from tampering
    created_at: datetime = Field(default_factory=utcnow)

    # Relationships
    hosts: List["DhcpHost"] = Relationship(
        back_populates="subnet",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    options: List["DhcpOption"] = Relationship(
        back_populates="subnet",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class DhcpHost(SQLModel, table=True):
    """Static reservation (MAC → IP)."""
    __tablename__ = "dhcp_host"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    subnet_id: uuid.UUID = Field(foreign_key="dhcp_subnet.id", index=True)
    hostname: str = Field(max_length=100)
    mac_address: str = Field(max_length=17)      # AA:BB:CC:DD:EE:FF
    ip_address: str = Field(max_length=50)
    description: str = Field(default="", max_length=255)
    created_at: datetime = Field(default_factory=utcnow)

    # Relationship
    subnet: "DhcpSubnet" = Relationship(back_populates="hosts")


class DhcpOption(SQLModel, table=True):
    """Custom DHCP option (global or per-subnet)."""
    __tablename__ = "dhcp_option"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    subnet_id: Optional[uuid.UUID] = Field(
        default=None, foreign_key="dhcp_subnet.id", index=True
    )  # NULL = global option
    option_name: str = Field(max_length=100)     # e.g. "ntp-servers"
    option_value: str = Field(max_length=500)    # e.g. "pool.ntp.org"

    # Relationship
    subnet: Optional["DhcpSubnet"] = Relationship(back_populates="options")


class DhcpSettings(SQLModel, table=True):
    """Global DHCP service settings (singleton row)."""
    __tablename__ = "dhcp_settings"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    singleton_key: str = Field(default="default", max_length=10, unique=True)
    # Desired runtime state (persisted). True = service should be running; restored on app startup.
    service_enabled: bool = Field(default=False)


# --- Pydantic Schemas ---

# --- Validation ---
#
# Every value below ends up in Kea's configuration (madmind writes it as JSON
# from typed values and checks each one again): these helpers refuse at the
# API what Kea or madmind would refuse, so one bad row never stops the whole
# configuration. They are also used by sync.py for rows that did not come
# through the API (restored archives, older versions).

MAC_RE = re.compile(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}')
HOST_DECL_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')
IFACE_RE = re.compile(r'[A-Za-z0-9._@-]{1,15}')
_LABEL_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,62}')

# The DHCPv4 options that can be set (Kea's names) and how Kea reads their
# value; the same table as madmind's (madmind-api/src/dhcp.rs, OPTIONS).
# subnet-mask and dhcp-server-identifier are Kea's own.
_IPS, _IP, _BOOL, _U8, _U16, _U32, _I32, _TEXT, _FQDNS, _U16S, _PAIRS, _ROUTES = (
    "ipv4-list", "ipv4", "bool", "u8", "u16", "u32", "i32", "text", "fqdn-list", "u16-list", "ipv4-pairs",
    "classless-routes")
KEA_OPTIONS = {
    "time-offset": _I32, "routers": _IPS, "time-servers": _IPS, "name-servers": _IPS,
    "domain-name-servers": _IPS, "log-servers": _IPS, "cookie-servers": _IPS, "lpr-servers": _IPS,
    "impress-servers": _IPS, "resource-location-servers": _IPS, "boot-size": _U16, "merit-dump": _TEXT,
    "domain-name": _TEXT, "swap-server": _IP, "root-path": _TEXT, "extensions-path": _TEXT,
    "ip-forwarding": _BOOL, "non-local-source-routing": _BOOL, "max-dgram-reassembly": _U16,
    "default-ip-ttl": _U8, "path-mtu-aging-timeout": _U32, "interface-mtu": _U16, "all-subnets-local": _BOOL,
    "broadcast-address": _IP, "perform-mask-discovery": _BOOL, "mask-supplier": _BOOL, "router-discovery": _BOOL,
    "router-solicitation-address": _IP, "static-routes": _PAIRS, "trailer-encapsulation": _BOOL,
    "arp-cache-timeout": _U32, "ieee802-3-encapsulation": _BOOL, "default-tcp-ttl": _U8,
    "tcp-keepalive-interval": _U32, "tcp-keepalive-garbage": _BOOL, "nis-domain": _TEXT, "nis-servers": _IPS,
    "ntp-servers": _IPS, "netbios-name-servers": _IPS, "netbios-dd-server": _IPS, "netbios-node-type": _U8,
    "netbios-scope": _TEXT, "font-servers": _IPS, "x-display-manager": _IPS, "vendor-class-identifier": _TEXT,
    "tftp-server-name": _TEXT, "boot-file-name": _TEXT, "mobile-ip-home-agent": _IPS, "smtp-server": _IPS,
    "pop-server": _IPS, "nntp-server": _IPS, "www-server": _IPS, "finger-server": _IPS, "irc-server": _IPS,
    "streettalk-server": _IPS, "uap-servers": _TEXT, "pcode": _TEXT, "tcode": _TEXT, "v6-only-preferred": _U32,
    "v4-captive-portal": _TEXT, "auto-config": _U8, "name-service-search": _U16S, "domain-search": _FQDNS,
    "classless-static-route": _ROUTES, "sip-ua-cs-domains": _FQDNS, "pana-agent": _IPS, "capwap-ac-v4": _IPS,
}
_INT_RANGE = {_U8: (0, 255), _U16: (0, 65535), _U32: (0, 4294967295), _I32: (-2147483648, 2147483647)}


def _is_ipv4(v: str) -> bool:
    try:
        validation.ip_address(v, "ip", version=4)
        return True
    except ValueError:
        return False


def _is_int(v: str, kind: str) -> bool:
    lo, hi = _INT_RANGE[kind]
    return bool(re.fullmatch(r'-?\d+', v)) and lo <= int(v) <= hi


def valid_domain(v: str) -> bool:
    v = v[:-1] if v.endswith(".") else v
    return 0 < len(v) <= 253 and all(_LABEL_RE.fullmatch(lbl) for lbl in v.split("."))


def check_ipv4_list(v, field):
    """Lists of IPv4 addresses ('a, b'), normalised."""
    items = [i for i in re.split(r'[,\s]+', str(v)) if i]
    if not items:
        raise ValueError(f"{field}: almeno un indirizzo")
    return ", ".join(validation.ip_address(i, field, version=4) for i in items)


def check_option(name, value) -> str:
    """The value of an option as Kea takes it (normalised), or ValueError.
    A value in the form dhcpd used ("text" in quotes, lists separated by
    spaces) is converted."""
    name = str(name)
    kind = KEA_OPTIONS.get(name)
    if kind is None:
        raise ValueError(f"Opzione non supportata: {name}")
    value = validation.no_control_chars(value, "valore opzione", 255).strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    items = [i.strip() for i in value.split(",")]
    if kind in (_IPS, _PAIRS):
        items = [i for i in re.split(r'[,\s]+', value) if i]
    ok = bool(value) and len(value.encode()) <= 255 and not any(0x7f <= ord(c) <= 0x9f for c in value)
    if ok:
        if kind == _IPS:
            ok = 0 < len(items) <= 63 and all(_is_ipv4(i) for i in items)
        elif kind == _PAIRS:
            ok = len(items) % 2 == 0 and all(_is_ipv4(i) for i in items)
        elif kind == _IP:
            ok = _is_ipv4(value)
        elif kind == _BOOL:
            value = value.lower()
            ok = value in ("true", "false")
        elif kind in _INT_RANGE:
            ok = _is_int(value, kind)
        elif kind == _TEXT:
            ok = "\\" not in value
        elif kind == _FQDNS:
            ok = all(valid_domain(i) for i in items)
        elif kind == _U16S:
            ok = all(_is_int(i, _U16) for i in items)
        elif kind == _ROUTES:
            def route(r):
                m = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)/(\d{1,2})\s+-\s+(\d+\.\d+\.\d+\.\d+)', r)
                return bool(m) and _is_ipv4(m[1]) and int(m[2]) <= 32 and _is_ipv4(m[3])
            ok = all(route(i) for i in items)
    if not ok:
        raise ValueError(f"Valore non valido per l'opzione {name}")
    if kind in (_IPS, _PAIRS):
        return ", ".join(str(validation.ip_address(i, "ip", version=4)) for i in items)
    if kind in (_FQDNS, _U16S, _ROUTES):
        return ", ".join(re.sub(r'\s+', ' ', i) for i in items)
    return value


class _SubnetValidators(SQLModel):
    @field_validator('name', mode='before', check_fields=False)
    @classmethod
    def v_name(cls, v):
        return v if v is None else validation.no_control_chars(v, "nome", 100)

    @field_validator('network', mode='before', check_fields=False)
    @classmethod
    def v_network(cls, v):
        if v is None:
            return v
        validation.ip_network(v, "rete", version=4)
        return str(v).strip()

    @field_validator('range_start', 'range_end', 'gateway', mode='before', check_fields=False)
    @classmethod
    def v_ip(cls, v, info):
        return v if v is None else validation.ip_address(v, info.field_name, version=4)

    @field_validator('dns_servers', mode='before', check_fields=False)
    @classmethod
    def v_dns(cls, v):
        return v if v is None else check_ipv4_list(v, "dns_servers")

    @field_validator('domain_name', mode='before', check_fields=False)
    @classmethod
    def v_domain(cls, v):
        return v if v in (None, "") else validation.hostname(v, "domain_name")

    @field_validator('interface', mode='before', check_fields=False)
    @classmethod
    def v_iface(cls, v):
        if v is not None and not IFACE_RE.fullmatch(str(v)):
            raise ValueError(f"Interfaccia non valida: {v}")
        return v

    @field_validator('lease_time', 'max_lease_time', mode='before', check_fields=False)
    @classmethod
    def v_lease(cls, v, info):
        if v is not None and not 60 <= int(v) <= 2_147_483_647:
            raise ValueError(f"{info.field_name}: secondi non validi (min 60)")
        return v


class _HostValidators(SQLModel):
    @field_validator('hostname', mode='before', check_fields=False)
    @classmethod
    def v_hostname(cls, v):
        # Used as the name of the host { } declaration
        if v is not None and not HOST_DECL_RE.fullmatch(str(v)):
            raise ValueError("Hostname non valido: lettere, cifre, '.', '_' o '-' (max 63)")
        return v

    @field_validator('mac_address', mode='before', check_fields=False)
    @classmethod
    def v_mac(cls, v):
        if v is not None and not MAC_RE.fullmatch(str(v)):
            raise ValueError("MAC address non valido (AA:BB:CC:DD:EE:FF)")
        return v

    @field_validator('ip_address', mode='before', check_fields=False)
    @classmethod
    def v_ip(cls, v):
        return v if v is None else validation.ip_address(v, "ip_address", version=4)

    @field_validator('description', mode='before', check_fields=False)
    @classmethod
    def v_description(cls, v):
        return v if v is None else validation.no_control_chars(v, "descrizione", 255)


class DhcpSubnetCreate(_SubnetValidators):
    name: str
    network: str
    range_start: str
    range_end: str
    gateway: str
    dns_servers: str = "8.8.8.8, 1.1.1.1"
    domain_name: Optional[str] = None
    interface: str
    lease_time: int = 86400
    max_lease_time: int = 172800
    enabled: bool = True


class DhcpSubnetRead(SQLModel):
    id: uuid.UUID
    name: str
    network: str
    range_start: str
    range_end: str
    gateway: str
    dns_servers: str
    domain_name: Optional[str]
    interface: str
    lease_time: int
    max_lease_time: int
    enabled: bool
    managed: bool = False
    created_at: datetime
    host_count: int = 0
    active_leases: int = 0


class DhcpSubnetUpdate(_SubnetValidators):
    name: Optional[str] = None
    range_start: Optional[str] = None
    range_end: Optional[str] = None
    gateway: Optional[str] = None
    dns_servers: Optional[str] = None
    domain_name: Optional[str] = None
    interface: Optional[str] = None
    lease_time: Optional[int] = None
    max_lease_time: Optional[int] = None
    enabled: Optional[bool] = None


class DhcpHostCreate(_HostValidators):
    hostname: str
    mac_address: str
    ip_address: str
    description: str = ""


class DhcpHostRead(SQLModel):
    id: uuid.UUID
    subnet_id: uuid.UUID
    hostname: str
    mac_address: str
    ip_address: str
    description: str
    created_at: datetime


class DhcpHostUpdate(_HostValidators):
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    description: Optional[str] = None


class DhcpOptionCreate(SQLModel):
    subnet_id: Optional[uuid.UUID] = None
    option_name: str
    option_value: str

    @model_validator(mode='after')
    def _check(self):
        self.option_value = check_option(self.option_name, self.option_value)
        return self


class DhcpOptionRead(SQLModel):
    id: uuid.UUID
    subnet_id: Optional[uuid.UUID]
    option_name: str
    option_value: str


class DhcpLeaseInfo(SQLModel):
    """A lease of Kea's, read through madmind (not stored in the DB)."""
    ip_address: str
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    starts: Optional[str] = None
    ends: Optional[str] = None
    state: str = "active"       # active, declined, expired
    subnet_name: Optional[str] = None


class DhcpServiceStatus(SQLModel):
    """Service status response."""
    running: bool
    enabled: bool
    uptime: Optional[str] = None
    total_subnets: int = 0
    total_hosts: int = 0
    total_leases: int = 0
    config_valid: Optional[bool] = None
    # Why Kea did not take the last configuration (until one succeeds)
    error: Optional[str] = None
