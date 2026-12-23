"""Identity providers and accounts, with the schemas of their API."""
import re
import uuid
from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import field_validator
from sqlalchemy import JSON, Column, Text, UniqueConstraint
from sqlmodel import Field, SQLModel

from core import validation
from core.timeutil import utcnow

HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9-]{1,63})*\.?")
MAX_IMPORT = 200


class IdentityProvider(SQLModel, table=True):
    """An Active Directory domain accounts come from. Read only for MADMIN."""
    __tablename__ = "identity_provider"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    type: str = Field(default="ad", max_length=20)
    name: str = Field(max_length=100)
    enabled: bool = Field(default=True)
    domain: str = Field(max_length=253)
    # Domain controllers by name (the certificate is checked against it), tried in order
    servers: List[str] = Field(default=[], sa_column=Column(JSON))
    tls: str = Field(default="ldaps", max_length=10)  # ldaps (636) | starttls (389)
    ca_pem: Optional[str] = Field(default=None, sa_column=Column(Text))  # None = the system's CAs
    # Who resolves the controllers' names, when the machine's own DNS does not
    dns_server: Optional[str] = Field(default=None, max_length=45)
    bind_user: str = Field(max_length=255)
    bind_password: Optional[str] = Field(default=None, sa_column=Column(Text))  # core.secrets
    # Where to look (distinguished names); None = the whole domain. A person
    # outside user_base is not in the directory for MADMIN, group_base only
    # limits the groups offered.
    user_base: Optional[str] = Field(default=None, max_length=1000)
    group_base: Optional[str] = Field(default=None, max_length=1000)

    # The last time the directory answered: accounts stay valid for a while without it
    last_ok: Optional[datetime] = Field(default=None)
    last_error: Optional[str] = Field(default=None, max_length=500)
    # Sessions were closed because the directory was away for too long
    lapsed: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow)


class IdentityAccount(SQLModel, table=True):
    """One person. Modules keep its id (a plain UUID, no foreign key)."""
    __tablename__ = "identity_account"
    __table_args__ = (UniqueConstraint("provider_id", "subject", name="uq_identity_account_subject"),)

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    # None = local
    provider_id: Optional[uuid.UUID] = Field(default=None, foreign_key="identity_provider.id", index=True)
    # objectGUID: names and addresses are reassigned, this never is
    subject: str = Field(max_length=64)
    login: str = Field(max_length=255, index=True)  # sAMAccountName, or the local name
    upn: Optional[str] = Field(default=None, max_length=255)
    display_name: str = Field(default="", max_length=255)
    email: Optional[str] = Field(default=None, max_length=255)

    enabled: bool = Field(default=True)  # False = blocked here, whatever the directory says
    directory_state: str = Field(default="ok", max_length=20)  # ok | disabled | expired | missing
    password_hash: Optional[str] = Field(default=None, max_length=255)  # local accounts only

    # One-time codes (totp.py): encrypted secret, whether a login used it, last step used
    totp_secret: Optional[str] = Field(default=None, max_length=255)
    totp_confirmed: bool = Field(default=False)
    totp_last_step: Optional[int] = Field(default=None)

    # When a password was last accepted; emptied when the account's sessions are
    # closed (which login a token comes from: IdentityLogin)
    password_ok_at: Optional[datetime] = Field(default=None)
    last_login: Optional[datetime] = Field(default=None)
    last_check: Optional[datetime] = Field(default=None)
    # Its sessions still have to be closed (retried until every module did)
    close_pending: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow)


class IdentityLogin(SQLModel, table=True):
    """A login a service gave a token for (an OpenVPN session): the token is
    good only while its login is here. Closing the account's sessions deletes
    them all, so a later login does not bring the older tokens back. Not in
    the backup."""
    __tablename__ = "identity_login"

    key: str = Field(primary_key=True, max_length=64)  # SHA-256, made by the service
    account_id: uuid.UUID = Field(index=True)
    created_at: datetime = Field(default_factory=utcnow)


class AccessProfile(SQLModel, table=True):
    """What the members of some directory groups get in the modules. Members and
    access follow the directory at every check."""
    __tablename__ = "identity_profile"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    provider_id: uuid.UUID = Field(foreign_key="identity_provider.id", index=True)
    name: str = Field(max_length=100)
    groups: List[Dict] = Field(default=[], sa_column=Column(JSON))  # [{"subject": objectGUID, "name"}]
    # [{"module", "resource", "role", "options"}]: ids of the module's hook (GrantWrite)
    grants: List[Dict] = Field(default=[], sa_column=Column(JSON))
    last_sync: Optional[datetime] = Field(default=None)
    last_error: Optional[str] = Field(default=None, max_length=500)
    created_at: datetime = Field(default_factory=utcnow)


class AccessMember(SQLModel, table=True):
    """Who is in a profile, as of the last check."""
    __tablename__ = "identity_profile_member"

    profile_id: uuid.UUID = Field(foreign_key="identity_profile.id", primary_key=True)
    account_id: uuid.UUID = Field(foreign_key="identity_account.id", primary_key=True, index=True)


# --- API schemas ----------------------------------------------------------------

def _host(v: str) -> str:
    v = (v or "").strip().rstrip(".").lower()
    if not HOST_RE.fullmatch(v):
        raise ValueError(f"nome host non valido: {v[:60]!r}")
    return v


def _text(v: Optional[str], limit: int = 255) -> Optional[str]:
    v = (v or "").strip()
    if len(v) > limit or any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("testo troppo lungo o con caratteri di controllo")
    return v or None


def _required(v: Optional[str]) -> str:
    if not v:
        raise ValueError("campo obbligatorio")
    return v


class _DnsServer(SQLModel):
    dns_server: Optional[str] = None

    @field_validator("dns_server", mode="before")
    @classmethod
    def _v_dns(cls, v):
        return validation.ip_address(v, "dns_server") if v else None


class DiscoverRequest(_DnsServer):
    domain: str

    @field_validator("domain")
    @classmethod
    def _v_domain(cls, v):
        return _host(v)


class CertificateRequest(_DnsServer):
    server: str
    tls: Literal["ldaps", "starttls"] = "ldaps"

    @field_validator("server")
    @classmethod
    def _v_server(cls, v):
        return _host(v)


class ProviderWrite(_DnsServer):
    """A provider as the wizard sends it. No password = keep the stored one."""
    name: str
    enabled: bool = True
    domain: str
    servers: List[str]
    tls: Literal["ldaps", "starttls"] = "ldaps"
    ca_pem: Optional[str] = None
    bind_user: str
    bind_password: Optional[str] = None
    user_base: Optional[str] = None
    group_base: Optional[str] = None

    @field_validator("user_base", "group_base")
    @classmethod
    def _v_base(cls, v):
        v = _text(v, 1000)
        if v:
            from .ldap_client import dn_parts
            dn_parts(v)
        return v

    @field_validator("name")
    @classmethod
    def _v_name(cls, v):
        return _required(_text(v, 100))

    @field_validator("bind_user")
    @classmethod
    def _v_bind_user(cls, v):
        return _required(_text(v))

    @field_validator("domain")
    @classmethod
    def _v_domain(cls, v):
        return _host(v)

    @field_validator("servers")
    @classmethod
    def _v_servers(cls, v):
        out = list(dict.fromkeys(_host(s) for s in v or []))
        if not 1 <= len(out) <= 10:
            raise ValueError("servono da 1 a 10 domain controller")
        return out

    @field_validator("ca_pem")
    @classmethod
    def _v_ca(cls, v):
        v = (v or "").strip()
        if not v:
            return None
        from cryptography import x509
        try:
            if len(v) > 64 * 1024 or not v.isascii() or "PRIVATE KEY" in v:
                raise ValueError
            certs = x509.load_pem_x509_certificates(v.encode())
        except ValueError:
            raise ValueError("certificato CA non valido: serve un file PEM")
        from cryptography.hazmat.primitives.serialization import Encoding
        # only the certificates, not whatever text came around them
        return "".join(c.public_bytes(Encoding.PEM).decode() for c in certs)


class ProviderRead(SQLModel):
    id: uuid.UUID
    type: str
    name: str
    enabled: bool
    domain: str
    servers: List[str]
    tls: str
    ca_pem: Optional[str]
    dns_server: Optional[str]
    bind_user: str
    user_base: Optional[str]
    group_base: Optional[str]
    last_ok: Optional[datetime]
    last_error: Optional[str]
    accounts: int = 0


class SourceRead(SQLModel):
    """A provider as the directory picker needs it."""
    id: uuid.UUID
    name: str
    domain: str
    enabled: bool
    last_error: Optional[str] = None


class AccountRead(SQLModel):
    id: uuid.UUID
    provider_id: Optional[uuid.UUID]
    provider: Optional[str] = None
    login: str
    upn: Optional[str]
    display_name: str
    email: Optional[str]
    enabled: bool
    # ok, or why it cannot sign in: blocked | disabled | expired | missing |
    # provider_off | unreachable
    state: str = "ok"
    last_login: Optional[datetime]
    last_check: Optional[datetime]
    panel_user: Optional[str] = None
    totp: str = "none"  # one-time codes: none | pending | on
    profiles: List[str] = []  # names of the access profiles they are in


class LocalAccountCreate(SQLModel):
    login: str
    password: str
    display_name: str = ""
    email: Optional[str] = None

    @field_validator("login")
    @classmethod
    def _v_login(cls, v):
        from core.auth.service import validate_username
        ok, msg = validate_username(v)
        if not ok:
            raise ValueError(msg)
        return v

    @field_validator("display_name", "email")
    @classmethod
    def _v_texts(cls, v):
        return _text(v)


class AccountUpdate(SQLModel):
    enabled: Optional[bool] = None
    # local accounts only: the others are read from the directory
    password: Optional[str] = None
    display_name: Optional[str] = None
    email: Optional[str] = None

    @field_validator("display_name", "email")
    @classmethod
    def _v_texts(cls, v):
        return _text(v)


class ImportRequest(SQLModel):
    """People picked in the directory, by objectGUID: names are read again from it."""
    provider_id: uuid.UUID
    subjects: List[uuid.UUID]

    @field_validator("subjects")
    @classmethod
    def _v_subjects(cls, v):
        v = list(dict.fromkeys(v))
        if not 1 <= len(v) <= MAX_IMPORT:
            raise ValueError(f"da 1 a {MAX_IMPORT} persone per volta")
        return v


class PanelAccessRequest(SQLModel):
    # None = made from the login name
    username: Optional[str] = None
    totp_enforced: bool = False


class GroupRef(SQLModel):
    """A directory group: the id decides, the name is only shown."""
    subject: uuid.UUID
    name: str = ""

    @field_validator("name")
    @classmethod
    def _v_name(cls, v):
        return _text(v) or ""


class GrantWrite(SQLModel):
    """Something of a module: which one, in which role, with which options."""
    module: str = Field(max_length=50)
    resource: str = Field(max_length=100)
    role: Optional[str] = Field(default=None, max_length=100)
    options: Dict[str, bool] = {}


class ProfileMembers(SQLModel):
    provider_id: uuid.UUID
    groups: List[GroupRef]

    @field_validator("groups")
    @classmethod
    def _v_groups(cls, v):
        v = list({g.subject: g for g in v}.values())
        if not 1 <= len(v) <= 20:
            raise ValueError("servono da 1 a 20 gruppi")
        return v


class ProfileWrite(ProfileMembers):
    name: str
    grants: List[GrantWrite]

    @field_validator("name")
    @classmethod
    def _v_name(cls, v):
        return _required(_text(v, 100))

    @field_validator("grants")
    @classmethod
    def _v_grants(cls, v):
        if not 1 <= len(v) <= 50:
            raise ValueError("servono da 1 a 50 accessi")
        if len({(g.module, g.resource) for g in v}) != len(v):
            raise ValueError("lo stesso accesso è indicato due volte")
        return v


class ProfileRead(SQLModel):
    id: uuid.UUID
    provider_id: uuid.UUID
    provider: str
    name: str
    groups: List[Dict]
    grants: List[Dict]
    members: int = 0
    last_sync: Optional[datetime]
    last_error: Optional[str]
    syncing: bool = False
