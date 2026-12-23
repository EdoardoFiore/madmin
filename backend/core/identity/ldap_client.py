"""
Active Directory over LDAP: blocking calls, run in a thread by the service.

- TLS always, certificate and host name verified; LDAPS (636) or StartTLS (389).
- Read only: a service account searches, a person's password is checked by a
  bind as that person.
- Domain controllers are tried in order, the next one only when one does not
  answer: credentials refused once are not sent to all of them.
- Referrals are not followed; what a person types is escaped in every filter.
"""
import hashlib
import ipaddress
import re
import socket
import ssl
import uuid
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, List, Optional

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)  # ldap3 2.9 on pyasn1 0.6
    from ldap3 import BASE, LEVEL, NONE, SIMPLE, SUBTREE, SYNC, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.conv import escape_filter_chars
    from ldap3.utils.dn import parse_dn

CONNECT_TIMEOUT = 4
RECEIVE_TIMEOUT = 8
# (search result code) sizeLimitExceeded: the entries that came are good
SIZE_LIMIT = 4
NEVER = 0x7FFFFFFFFFFFFFFF
PAGE = 500  # a controller gives at most 1000 entries per answer
PAGED_RESULTS = "1.2.840.113556.1.4.319"
IN_CHAIN = "1.2.840.113556.1.4.1941"  # members of nested groups too
USERS = "(objectCategory=person)(objectClass=user)"
USER_ATTRS = ["objectGUID", "sAMAccountName", "userPrincipalName", "displayName", "mail",
              "userAccountControl", "accountExpires"]
GROUP_ATTRS = ["objectGUID", "sAMAccountName", "description", "objectSid"]


class DirectoryError(Exception):
    """The directory did not answer as needed: says nothing about a person."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code  # unreachable | tls | bind | search | dns


class Refused(Exception):
    """The directory refused this person."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code  # credentials | disabled | expired | password_expired | must_change | locked | missing


@dataclass(frozen=True)
class Config:
    domain: str
    servers: tuple
    tls: str
    ca_pem: Optional[str]
    dns_server: Optional[str]
    bind_user: str
    bind_password: str = field(repr=False)
    user_base: Optional[str] = None  # where to look; None = the whole domain
    group_base: Optional[str] = None


@dataclass
class Person:
    subject: str
    login: str
    upn: Optional[str]
    display_name: str
    email: Optional[str]
    state: str  # ok | disabled | expired
    dn: str = ""


@dataclass
class Group:
    subject: str
    name: str
    description: str


# --- Names ------------------------------------------------------------------------

def _resolver(dns_server: Optional[str]):
    import dns.resolver
    r = dns.resolver.Resolver(configure=not dns_server)
    if dns_server:
        r.nameservers = [dns_server]
    r.lifetime = 5
    return r


def discover(domain: str, dns_server: Optional[str] = None) -> List[str]:
    """The domain controllers the domain publishes in DNS."""
    import dns.exception
    import dns.resolver
    try:
        found = _resolver(dns_server).resolve(f"_ldap._tcp.dc._msdcs.{domain}", "SRV")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError) as e:
        raise DirectoryError("dns", f"DNS: {e}") from e
    records = sorted(found, key=lambda r: (r.priority, -r.weight, str(r.target)))
    return list(dict.fromkeys(str(r.target).rstrip(".").lower() for r in records))[:10]


def _addresses(host: str, port: int, dns_server: Optional[str]) -> List[str]:
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    if dns_server:
        import dns.exception
        try:
            return [str(a) for a in _resolver(dns_server).resolve(host, "A")]
        except dns.exception.Timeout as e:
            raise DirectoryError("dns", f"{host}: il server DNS {dns_server} non risponde") from e
        except (dns.exception.DNSException, OSError) as e:
            raise DirectoryError("dns", f"{host}: {e}") from e
    try:
        return list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except OSError as e:
        raise DirectoryError("dns", f"{host}: {e}") from e


# --- TLS --------------------------------------------------------------------------

class _Verified(Tls):
    """ldap3's TLS with the context made here: the certificate must be good for
    the controller's name, even when connecting to an address."""

    def __init__(self, host: str, ca_pem: Optional[str], verify: bool = True):
        super().__init__(validate=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE)
        self._host = host
        self._context = context(ca_pem) if verify else _blind()

    def wrap_socket(self, connection, do_handshake=False):
        connection.socket = self._context.wrap_socket(connection.socket, server_hostname=self._host)


def context(ca_pem: Optional[str]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
    # Company CAs often lack the extensions RFC 5280 wants (Python 3.13 checks
    # them by default); an intermediate or the controller's own certificate may
    # be the one trusted
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def _blind() -> ssl.SSLContext:
    """Only to read the certificate a controller shows: nothing is sent on it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _open(host: str, tls: str, dns_server: Optional[str], ca_pem: Optional[str], user: Optional[str] = None,
          password: Optional[str] = None, verify: bool = True) -> Connection:
    """A TLS connection to a controller, not bound yet."""
    port = 636 if tls == "ldaps" else 389
    last: Optional[Exception] = None
    for address in _addresses(host, port, dns_server):
        server = Server(f"[{address}]" if ":" in address else address, port=port, use_ssl=tls == "ldaps",
                        tls=_Verified(host, ca_pem, verify), get_info=NONE, connect_timeout=CONNECT_TIMEOUT)
        conn = Connection(server, user=user, password=password, authentication=SIMPLE if user else None,
                          client_strategy=SYNC, auto_referrals=False, receive_timeout=RECEIVE_TIMEOUT,
                          read_only=True, raise_exceptions=False)
        try:
            conn.open(read_server_info=False)
            if tls != "ldaps" and not conn.start_tls(read_server_info=False):
                raise DirectoryError("tls", f"{host}: StartTLS rifiutato")
            return conn
        except DirectoryError:
            _close(conn)
            raise
        except (LDAPException, OSError, ssl.SSLError) as e:
            _close(conn)
            last = e
            if "certificate" in str(e).lower():
                raise DirectoryError("tls", f"{host}: certificato non accettato: {_reason(e)}") from e
    raise DirectoryError("unreachable", f"{host}: {_reason(last)}") from last


def _reason(e: Optional[Exception]) -> str:
    text = re.sub(r"\s+", " ", str(e or "nessun indirizzo"))
    tls = re.search(r"certificate verify failed: (.+?) ?\(_ssl", text)
    if tls:
        return tls.group(1)[:200]
    return text[:200]


def _close(conn: Connection) -> None:
    try:
        conn.unbind()
    except Exception:
        pass


def certificate(host: str, tls: str, dns_server: Optional[str] = None) -> dict:
    """The certificates a controller shows, NOT verified: for a person to
    compare the fingerprint and decide to trust it."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    conn = _open(host, tls, dns_server, None, verify=False)
    try:
        sock = conn.socket
        chain = getattr(sock, "get_unverified_chain", None)  # Python 3.13
        ders = list(chain()) if chain else [sock.getpeercert(True)]
    finally:
        _close(conn)
    certs = []
    for der in ders:
        c = x509.load_der_x509_certificate(der)
        try:
            is_ca = bool(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        except x509.ExtensionNotFound:
            is_ca = False
        certs.append({
            "subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "ca": is_ca,
            "not_after": c.not_valid_after_utc.isoformat(),
            "sha256": ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest()),
            "pem": c.public_bytes(Encoding.PEM).decode(),
        })
    return {"server": host, "certificates": certs}


# --- Directory ----------------------------------------------------------------------

def _one(raw: dict, name: str) -> Optional[bytes]:
    values = raw.get(name) or []
    return values[0] if values else None


def _str(raw: dict, name: str, limit: int = 255) -> str:
    text = (_one(raw, name) or b"").decode("utf-8", "replace")
    return "".join(c for c in text if ord(c) >= 32 and ord(c) != 127)[:limit]


def _int(raw: dict, name: str) -> int:
    try:
        return int(_one(raw, name) or 0)
    except ValueError:
        return 0


def _filetime(when: datetime) -> int:
    """100 ns units since 1601, as Active Directory counts time."""
    return (when - datetime(1601, 1, 1, tzinfo=timezone.utc)) // timedelta(microseconds=1) * 10


def _expired(filetime: int, now: Optional[datetime] = None) -> bool:
    """accountExpires: 100 ns units since 1601; 0 and the maximum = never."""
    if filetime <= 0 or filetime >= NEVER:
        return False
    try:
        when = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=filetime // 10)
    except OverflowError:
        return False
    return when <= (now or datetime.now(timezone.utc))


def person(entry: dict) -> Optional[Person]:
    raw = entry.get("raw_attributes") or {}
    guid, login = _one(raw, "objectGUID"), _str(raw, "sAMAccountName")
    if not guid or len(guid) != 16 or not login:
        return None
    state = "ok"
    if _int(raw, "userAccountControl") & 2:
        state = "disabled"
    elif _expired(_int(raw, "accountExpires")):
        state = "expired"
    return Person(subject=str(uuid.UUID(bytes_le=guid)), login=login, upn=_str(raw, "userPrincipalName") or None,
                  display_name=_str(raw, "displayName") or login, email=_str(raw, "mail") or None, state=state,
                  dn=entry.get("dn") or "")


def dn_parts(dn: str) -> List[tuple]:
    """[(attribute, value)] of a distinguished name, to compare it. ValueError when it is not one."""
    try:
        return [(a.strip().casefold(), v.strip().casefold()) for a, v, _ in parse_dn(dn)]
    except LDAPException as e:
        raise ValueError(f"percorso LDAP non valido: {dn[:100]!r}") from e


def dn_name(dn: str) -> str:
    """The first value of a distinguished name, as people read it."""
    return re.sub(r"\\(.)", r"\1", parse_dn(dn)[0][1])


def guid_filter(subject: str) -> str:
    return "(objectGUID=" + "".join(f"\\{b:02x}" for b in uuid.UUID(subject).bytes_le) + ")"


def text_filter(text: str) -> str:
    """The people whose name, login or address matches what was typed."""
    t = escape_filter_chars(text.strip())
    if not t:
        return ""
    return f"(|(sAMAccountName={t}*)(userPrincipalName={t}*)(mail={t}*)(displayName=*{t}*))"


# AcceptSecurityContext error codes in the message of a refused bind
_BIND_CODES = {"52e": "credentials", "525": "credentials", "530": "credentials", "531": "credentials",
               "532": "password_expired", "533": "disabled", "701": "expired", "773": "must_change", "775": "locked"}


def refusal(message: str) -> str:
    m = re.search(r"\bdata ([0-9a-f]{3,4})\b", message or "")
    return _BIND_CODES.get(m.group(1), "credentials") if m else "credentials"


class Directory:
    """A bound connection to the first controller that answers (with ...)."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.host = ""
        self._conn: Optional[Connection] = None
        self._base: Optional[str] = None

    def __enter__(self) -> "Directory":
        if not self.cfg.bind_password:
            raise DirectoryError("bind", "password dell'account di servizio mancante")
        errors = []
        for host in self.cfg.servers:
            try:
                conn = self._connect(host, self._bind_name(), self.cfg.bind_password)
            except DirectoryError as e:
                errors.append(e)
                continue
            if not self._bound(conn):
                code = refusal((conn.result or {}).get("message", ""))
                _close(conn)
                raise DirectoryError("bind", f"{host}: account di servizio rifiutato ({code})")
            self.host, self._conn = host, conn
            return self
        if not errors:
            raise DirectoryError("unreachable", "nessun domain controller")
        # a certificate refused says more than the controllers that are off
        first = next((e for e in errors if e.code == "tls"), errors[0])
        raise DirectoryError(first.code, "; ".join(str(e) for e in errors)[:450])

    def __exit__(self, *_exc) -> None:
        if self._conn is not None:
            _close(self._conn)

    def _bind_name(self) -> str:
        u = self.cfg.bind_user
        return u if any(c in u for c in "@\\=") else f"{u}@{self.cfg.domain}"

    def _connect(self, host: str, user: str, password: str) -> Connection:
        return _open(host, self.cfg.tls, self.cfg.dns_server, self.cfg.ca_pem, user, password)

    @staticmethod
    def _bound(conn: Connection) -> bool:
        try:
            return bool(conn.bind(read_server_info=False))
        except (LDAPException, OSError) as e:
            _close(conn)
            raise DirectoryError("unreachable", _reason(e)) from e

    def _search(self, base: str, flt: str, attrs: List[str], scope=SUBTREE, limit: int = 0) -> tuple:
        """(entries, truncated)."""
        try:
            self._conn.search(base, flt, search_scope=scope, attributes=attrs, size_limit=limit,
                              time_limit=RECEIVE_TIMEOUT - 1)
        except (LDAPException, OSError) as e:
            raise DirectoryError("search", f"{self.host}: {_reason(e)}") from e
        result = self._conn.result or {}
        code = result.get("result")
        if code not in (0, SIZE_LIMIT):
            raise DirectoryError("search", f"{self.host}: ricerca: {result.get('description')}")
        entries = [e for e in self._conn.response or [] if e.get("type") == "searchResEntry"]
        # Samba ignores the size limit of a request
        over = bool(limit) and len(entries) > limit
        return entries[:limit] if over else entries, over or code == SIZE_LIMIT

    @property
    def base(self) -> str:
        if self._base is None:
            entries, _ = self._search("", "(objectClass=*)", ["defaultNamingContext"], scope=BASE)
            self._base = _str(entries[0].get("raw_attributes") or {}, "defaultNamingContext", 1000) if entries else ""
            if not self._base:
                raise DirectoryError("search", f"{self.host}: non è un domain controller Active Directory")
        return self._base

    @property
    def user_base(self) -> str:
        return self.cfg.user_base or self.base

    def check_bases(self) -> None:
        """The places to look in are there, and in this domain."""
        domain = dn_parts(self.base)
        for dn in filter(None, (self.cfg.user_base, self.cfg.group_base)):
            if dn_parts(dn)[-len(domain):] != domain:
                raise DirectoryError("search", f"{dn}: non è nel dominio {self.base}")
            try:
                there, _ = self._search(dn, "(objectClass=*)", ["objectGUID"], scope=BASE)
            except DirectoryError:
                there = []
            if not there:
                raise DirectoryError("search", f"{dn}: percorso non trovato")

    def containers(self) -> tuple:
        """([{dn, name, depth}], truncated): where people and groups can be, as a
        tree. Every organizational unit, and the domain's own containers (Users)."""
        units, more = self._search(self.base, "(objectCategory=organizationalUnit)", ["objectGUID"])
        plain, _ = self._search(self.base, "(&(objectCategory=container)(!(showInAdvancedViewOnly=TRUE)))",
                                ["objectGUID"], scope=LEVEL)
        root = len(dn_parts(self.base))
        found = {tuple(reversed(dn_parts(dn))): dn for dn in (e["dn"] for e in units + plain)}
        return [{"dn": dn, "name": dn_name(dn), "depth": len(path) - root - 1}
                for path, dn in sorted(found.items())], more

    def users(self, text: str = "", group: Optional[str] = None, limit: int = 100) -> tuple:
        """People by name, or the members of a group (nested ones too)."""
        member = ""
        if group:
            member = self._member_filter(group)
            if member is None:
                raise DirectoryError("search", "gruppo non trovato")
        entries, truncated = self._search(self.user_base, f"(&{USERS}{member}{text_filter(text)})", USER_ATTRS, limit=limit)
        people = [p for p in map(person, entries) if p]
        return sorted(people, key=lambda p: (p.display_name.casefold(), p.login)), truncated

    def _member_filter(self, group: str) -> Optional[str]:
        """Who is in a group, nested ones too. None = no such group."""
        entries, _ = self._search(self.base, f"(&(objectCategory=group){guid_filter(group)})", GROUP_ATTRS)
        if not entries:
            return None
        member = f"(memberOf:{IN_CHAIN}:={escape_filter_chars(entries[0]['dn'])})"
        sid = _one(entries[0].get("raw_attributes") or {}, "objectSid")
        if sid and len(sid) >= 12:
            # the primary group (usually Domain Users) is not in memberOf
            member = f"(|{member}(primaryGroupID={int.from_bytes(sid[-4:], 'little')}))"
        return member

    def members(self, group: str, limit: int) -> Optional[dict]:
        """{subject: Person}, everybody in a group: None = no such group. Raises
        rather than giving a partial answer. Stops above `limit` people."""
        member = self._member_filter(group)
        if member is None:
            return None
        found, cookie = {}, None
        while True:
            try:
                self._conn.search(self.user_base, f"(&{USERS}{member})", search_scope=SUBTREE, attributes=USER_ATTRS,
                                  paged_size=PAGE, paged_cookie=cookie, time_limit=RECEIVE_TIMEOUT - 1)
            except (LDAPException, OSError) as e:
                raise DirectoryError("search", f"{self.host}: {_reason(e)}") from e
            result = self._conn.result or {}
            if result.get("result") != 0:
                raise DirectoryError("search", f"{self.host}: ricerca: {result.get('description')}")
            entries = [e for e in self._conn.response or [] if e.get("type") == "searchResEntry"]
            found.update((p.subject, p) for p in map(person, entries) if p)
            control = (result.get("controls") or {}).get(PAGED_RESULTS) or {}
            cookie = (control.get("value") or {}).get("cookie")
            if not cookie or len(found) > limit:
                return found

    def groups(self, text: str = "", limit: int = 50) -> tuple:
        t = escape_filter_chars(text.strip())
        entries, truncated = self._search(
            self.cfg.group_base or self.base, f"(&(objectCategory=group)(sAMAccountName=*{t}*))" if t else "(objectCategory=group)",
            GROUP_ATTRS, limit=limit)
        out = []
        for e in entries:
            raw = e.get("raw_attributes") or {}
            guid = _one(raw, "objectGUID")
            if guid and len(guid) == 16:
                out.append(Group(str(uuid.UUID(bytes_le=guid)), _str(raw, "sAMAccountName"), _str(raw, "description")))
        return sorted(out, key=lambda g: g.name.casefold()), truncated

    def by_subject(self, subjects: List[str]) -> dict:
        """{subject: Person}; one not there is not in the directory, or not
        under user_base. Raises
        rather than giving a partial answer: missing means access closed."""
        found = {}
        for i in range(0, len(subjects), 50):
            part = subjects[i:i + 50]
            entries, truncated = self._search(
                self.user_base, f"(&{USERS}(|{''.join(map(guid_filter, part))}))", USER_ATTRS)
            if truncated:
                raise DirectoryError("search", f"{self.host}: risposta incompleta")
            found.update((p.subject, p) for p in map(person, entries) if p)
        return found

    def _about_to_lock(self, dn: str) -> bool:
        """One more wrong password would lock the account in the whole domain:
        the last attempt is left to its owner. Unknown (the service account may
        not read the count) = no. Fine-grained password policies are not read."""
        def attrs(where, names):
            entries, _ = self._search(where, "(objectClass=*)", names, scope=BASE)
            return (entries[0].get("raw_attributes") or {}) if entries else {}
        policy = attrs(self.base, ["lockoutThreshold", "lockOutObservationWindow"])
        threshold = _int(policy, "lockoutThreshold")
        if threshold <= 0:
            return False
        user = attrs(dn, ["badPwdCount", "badPasswordTime"])
        if _int(user, "badPwdCount") < max(1, threshold - 1):
            return False
        # failures older than the window (a negative interval) do not count
        window = -_int(policy, "lockOutObservationWindow")
        age = _filetime(datetime.now(timezone.utc)) - _int(user, "badPasswordTime")
        return not 0 < window < age

    def check_password(self, subject: str, password: str) -> Person:
        """The person, or Refused. The bind goes to the controller that answered."""
        if not password:
            raise Refused("credentials")  # a bind without password succeeds as anonymous
        p = self.by_subject([subject]).get(subject)
        if p is None:
            raise Refused("missing")
        if p.state != "ok":
            raise Refused(p.state)
        if self._about_to_lock(p.dn):
            raise Refused("limited")
        conn = self._connect(self.host, p.dn, password)
        try:
            if not self._bound(conn):
                raise Refused(refusal((conn.result or {}).get("message", "")))
        finally:
            _close(conn)
        return p


def with_directory(cfg: Config, fn: Callable):
    with Directory(cfg) as d:
        return fn(d)
