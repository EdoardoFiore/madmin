"""Active Directory client (2.57.0) against a small LDAP server with real TLS:
certificate and host name checks, binds, empty passwords, escaping, states."""
import datetime as dt
import socketserver
import ssl
import threading
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from core.identity import ldap_client as lc
from core.identity.ldap_client import Config, Directory, DirectoryError, Refused
from ldap3.protocol import rfc4511 as ldap
from pyasn1.codec.ber import encoder

GUID = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")
DN = "CN=Mario Rossi,CN=Users,DC=acme,DC=test"
START_TLS = "1.3.6.1.4.1.1466.20037"


def _cert(subject, issuer=None, issuer_key=None, names=(), ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
         .not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256()), key, name


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    # no key identifiers: what old company CAs look like
    ca, ca_key, ca_name = _cert("ACME CA", ca=True)
    leaf, key, _ = _cert("dc1.acme.test", ca_name, ca_key, names=["dc1.acme.test"])
    other, _, _ = _cert("Someone else", ca=True)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    path = tmp_path_factory.mktemp("pki") / "server.pem"
    path.write_text(pem(leaf) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
    return {"ca": pem(ca), "leaf": pem(leaf), "other": pem(other), "server": str(path)}


def tlv(b):
    """(tag, value, rest) of the first BER element; None when it is not all there."""
    if len(b) < 2:
        return None
    n, at = b[1], 2
    if n & 0x80:
        at += n & 0x7F
        n = int.from_bytes(b[2:at], "big")
    return (b[0], b[at:at + n], b[at + n:]) if len(b) >= at + n else None


class Server(socketserver.ThreadingTCPServer):
    """Answers binds and searches; `people` is what a search for users finds."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, pem, start_tls=False):
        super().__init__(("127.0.0.1", 0), Handler)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(pem)
        self.start_tls = start_tls
        self.passwords = {"svc@acme.test": "service", DN: "right"}
        self.bind_message = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v3839"
        self.person = {"objectGUID": [GUID.bytes_le], "sAMAccountName": [b"mrossi"], "displayName": [b"Mario Rossi"],
                       "userPrincipalName": [b"mrossi@acme.test"], "mail": [b"m@acme.test"],
                       "userAccountControl": [b"512"], "accountExpires": [b"9223372036854775807"]}
        self.search_code = 0
        self.found = True
        self.copies = 1
        self.binds, self.plain_binds, self.searches = [], 0, []

    def handle_error(self, *_a):
        pass  # clients that refuse the certificate


class Handler(socketserver.BaseRequestHandler):
    def _send(self, mid, op, value):
        m = ldap.LDAPMessage()
        m["messageID"] = mid
        m["protocolOp"].setComponentByName(op, value)
        self.request.sendall(encoder.encode(m))

    @staticmethod
    def _result(cls, code=0, message=""):
        r = cls()
        r["resultCode"], r["matchedDN"], r["diagnosticMessage"] = code, "", message
        return r

    def handle(self):
        s, secure, buf = self.server, not self.server.start_tls, b""
        if secure:
            self.request = s.tls.wrap_socket(self.request, server_side=True)
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            buf += data
            while (message := tlv(buf)) is not None:
                buf = message[2]
                _, number, rest = tlv(message[1])
                mid = int.from_bytes(number, "big")
                op, req, _ = tlv(rest)
                if op == 0x77:  # extended
                    assert tlv(req)[1] == START_TLS.encode()
                    self._send(mid, "extendedResp", self._result(ldap.ExtendedResponse))
                    self.request, secure = s.tls.wrap_socket(self.request, server_side=True), True
                elif op == 0x60:  # bind: version, name, password
                    _, who, auth = tlv(tlv(req)[2])
                    who, pw = who.decode(), tlv(auth)[1].decode()
                    s.binds.append(who)
                    s.plain_binds += not secure
                    ok = pw == "" or s.passwords.get(who) == pw  # as AD: no password = anonymous, accepted
                    self._send(mid, "bindResponse",
                               self._result(ldap.BindResponse, 0 if ok else 49, "" if ok else s.bind_message))
                elif op == 0x63:  # search
                    s.searches.append(req)
                    if not tlv(req)[1]:  # no base: the root of the server
                        self._entry(mid, "", {"defaultNamingContext": [b"DC=acme,DC=test"]})
                    elif s.found:
                        for _ in range(s.copies):
                            self._entry(mid, DN, s.person)
                    self._send(mid, "searchResDone", self._result(ldap.SearchResultDone, s.search_code))
                elif op == 0x42:  # unbind
                    return

    def _entry(self, mid, dn, attrs):
        e = ldap.SearchResultEntry()
        e["object"] = dn
        for i, (k, values) in enumerate(attrs.items()):
            a = ldap.PartialAttribute()
            a["type"] = k
            for j, v in enumerate(values):
                a["vals"][j] = v
            e["attributes"][i] = a
        self._send(mid, "searchResEntry", e)


@pytest.fixture
def dc(pki, monkeypatch, request):
    server = Server(pki["server"], start_tls=getattr(request, "param", False))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real = lc.Server
    monkeypatch.setattr(lc, "Server", lambda host, port, **kw: real(host, port=server.server_address[1], **kw))
    monkeypatch.setattr(lc, "_addresses", lambda host, port, dns: ["127.0.0.1"])
    yield server
    server.shutdown()
    server.server_close()


def cfg(pki, **kw):
    base = dict(domain="acme.test", servers=("dc1.acme.test",), tls="ldaps", ca_pem=pki["ca"], dns_server=None,
                bind_user="svc", bind_password="service")
    return Config(**{**base, **kw})


def test_search(dc, pki):
    with Directory(cfg(pki)) as d:
        people, truncated = d.users("ross")
        assert d.base == "DC=acme,DC=test" and d.host == "dc1.acme.test"
    p = people[0]
    assert (p.subject, p.login, p.upn, p.display_name, p.state) == (
        str(GUID), "mrossi", "mrossi@acme.test", "Mario Rossi", "ok")
    assert not truncated and dc.binds == ["svc@acme.test"]


def test_only_under_the_chosen_path(dc, pki):
    ou, groups = "OU=Rome,DC=acme,DC=test", "OU=Groups,DC=acme,DC=test"
    with Directory(cfg(pki, user_base=ou, group_base=groups)) as d:
        d.check_bases()
        for look, base in ((lambda: d.users("ross"), ou), (lambda: d.by_subject([str(GUID)]), ou),
                           (lambda: d.members(str(GUID), 10), ou), (lambda: d.groups("x"), groups)):
            look()
            assert tlv(dc.searches[-1])[1].decode() == base
        dc.found = False
        with pytest.raises(DirectoryError, match="non trovato"):
            d.check_bases()
    with Directory(cfg(pki, user_base="OU=Rome,DC=other,DC=test")) as d:
        with pytest.raises(DirectoryError, match="non è nel dominio"):
            d.check_bases()


def test_containers_are_a_tree(dc, pki, monkeypatch):
    units = ["OU=Rome\\, Italy,OU=Offices,DC=acme,DC=test", "OU=Offices,DC=acme,DC=test"]
    with Directory(cfg(pki)) as d:
        assert d.base
        monkeypatch.setattr(d, "_search", lambda base, flt, *_a, **_kw: (
            [{"dn": dn} for dn in (units if "organizationalUnit" in flt else ["CN=Users,DC=acme,DC=test"])], False))
        found, more = d.containers()
    assert [(c["name"], c["depth"]) for c in found] == [("Users", 0), ("Offices", 0), ("Rome, Italy", 1)] and not more


def test_more_people_than_the_limit(dc, pki):
    """A server that ignores the size limit (Samba) must not fill the page."""
    dc.copies = 101
    with Directory(cfg(pki)) as d:
        people, truncated = d.users()
        assert len(people) == 100 and truncated
        dc.copies = 100
        assert d.users()[1] is False


def test_last_attempt_before_a_domain_lockout_is_not_used(dc, pki):
    now = lc._filetime(dt.datetime.now(dt.timezone.utc))
    minute = 60 * 10**7
    dc.person.update(lockoutThreshold=[b"5"], lockOutObservationWindow=[b"%d" % (-30 * minute)])

    def tries(count, minutes_ago):
        dc.person.update(badPwdCount=[b"%d" % count], badPasswordTime=[b"%d" % (now - minutes_ago * minute)])
        dc.binds.clear()
        with Directory(cfg(pki)) as d:
            try:
                d.check_password(str(GUID), "right")
            except Refused as e:
                assert DN not in dc.binds
                return e.code
        return "ok"
    assert tries(3, 1) == "ok"
    assert tries(4, 1) == "limited"
    assert tries(4, 31) == "ok"  # out of the window: the domain starts again from zero
    dc.person["lockoutThreshold"] = [b"0"]  # the domain never locks
    assert tries(50, 1) == "ok"
    dc.person["lockoutThreshold"] = [b"5"]
    del dc.person["badPwdCount"]  # not readable by the service account
    with Directory(cfg(pki)) as d:
        assert d.check_password(str(GUID), "right").login == "mrossi"


def test_group_members_include_nested_and_primary(dc, pki):
    dc.person["objectSid"] = [bytes(24) + (513).to_bytes(4, "little")]
    with Directory(cfg(pki)) as d:
        d.users(group=str(GUID))
    asked = dc.searches[-1]
    assert b"1.2.840.113556.1.4.1941" in asked and DN.encode() in asked
    assert b"primaryGroupID" in asked and b"513" in asked


def test_members_all_or_an_error(dc, pki):
    """An access profile takes access away: a partial answer is not an answer."""
    with Directory(cfg(pki)) as d:
        assert list(d.members(str(GUID), 10)) == [str(GUID)]
        assert b"1.2.840.113556.1.4.319" in dc.searches[-1] or b"1.2.840.113556.1.4.1941" in dc.searches[-1]
        for code in (1, 4, 51):
            dc.search_code = code
            with pytest.raises(DirectoryError):
                d.members(str(GUID), 10)
        dc.search_code, dc.found = 0, False
        assert d.members(str(GUID), 10) is None  # no such group


@pytest.mark.parametrize("dc", [True], indirect=True)
def test_start_tls_before_any_password(dc, pki):
    with Directory(cfg(pki, tls="starttls")) as d:
        assert d.check_password(str(GUID), "right").login == "mrossi"
    assert dc.binds == ["svc@acme.test", DN] and dc.plain_binds == 0


def test_certificate_must_be_trusted_and_of_that_host(dc, pki):
    for kw in ({"ca_pem": pki["other"]}, {"servers": ("dc2.acme.test",)}, {"ca_pem": None}):
        with pytest.raises(DirectoryError) as e, Directory(cfg(pki, **kw)):
            pass
        assert e.value.code == "tls", kw
    assert dc.binds == []  # no password sent to a server not verified
    # the controller's own certificate may be the one trusted
    with Directory(cfg(pki, ca_pem=pki["leaf"])):
        pass


def test_certificate_shown(dc, pki):
    shown = lc.certificate("dc1.acme.test", "ldaps")["certificates"][0]
    assert shown["pem"].strip() == pki["leaf"].strip() and len(shown["sha256"].split(":")) == 32
    assert dc.binds == []


def test_password(dc, pki):
    with Directory(cfg(pki)) as d:
        assert d.check_password(str(GUID), "right").subject == str(GUID)
        for data, code in (("52e", "credentials"), ("533", "disabled"), ("532", "password_expired"),
                           ("773", "must_change"), ("775", "locked"), ("999", "credentials")):
            dc.bind_message = f"80090308: LdapErr: comment: AcceptSecurityContext error, data {data}, v3839"
            with pytest.raises(Refused) as e:
                d.check_password(str(GUID), "wrong")
            assert e.value.code == code
        # the server would accept it (anonymous): never asked
        n = len(dc.binds)
        with pytest.raises(Refused):
            d.check_password(str(GUID), "")
        assert len(dc.binds) == n


def test_not_valid_in_the_directory(dc, pki):
    with Directory(cfg(pki)) as d:
        dc.person["userAccountControl"] = [b"514"]
        with pytest.raises(Refused) as e:
            d.check_password(str(GUID), "right")
        assert e.value.code == "disabled"
        dc.person["userAccountControl"], dc.person["accountExpires"] = [b"512"], [b"132223104000000000"]  # 2020
        with pytest.raises(Refused) as e:
            d.check_password(str(GUID), "right")
        assert e.value.code == "expired"
        dc.found = False
        with pytest.raises(Refused) as e:
            d.check_password(str(GUID), "right")
        assert e.value.code == "missing"


def test_a_failed_search_is_not_somebody_missing(dc, pki):
    dc.found = False
    with Directory(cfg(pki)) as d:
        for code in (1, 4, 51):  # operationsError, sizeLimitExceeded, busy
            dc.search_code = code
            with pytest.raises(DirectoryError):
                d.by_subject([str(GUID)])
        dc.search_code = 0
        assert d.by_subject([str(GUID)]) == {}


def test_service_account_refused_once(dc, pki):
    """Not tried on every controller: it would be locked."""
    with pytest.raises(DirectoryError) as e, Directory(
            cfg(pki, servers=("dc1.acme.test", "dc1.acme.test"), bind_password="old")):
        pass
    assert e.value.code == "bind" and len(dc.binds) == 1 and "old" not in str(e.value)


def test_next_controller_when_one_is_off(dc, pki, monkeypatch):
    monkeypatch.setattr(lc, "_addresses",
                        lambda host, port, dns: ["127.0.0.1"] if host == "dc1.acme.test" else [])
    with Directory(cfg(pki, servers=("dc0.acme.test", "dc1.acme.test"))) as d:
        assert d.host == "dc1.acme.test"
    with pytest.raises(DirectoryError) as e, Directory(cfg(pki, servers=("dc0.acme.test",))):
        pass
    assert e.value.code == "unreachable"


def test_filters():
    f = lc.text_filter("a*)(objectClass=*")
    assert "*)(objectClass" not in f and "\\2a\\29\\28objectClass=\\2a" in f
    assert lc.text_filter("  ") == ""
    assert lc.guid_filter(str(GUID)).count("\\") == 16
    with pytest.raises(ValueError):
        lc.guid_filter("*)(cn=*")


def test_expiry():
    assert not lc._expired(0) and not lc._expired(lc.NEVER)
    assert lc._expired(132223104000000000) and not lc._expired(150000000000000000)


def test_password_not_in_repr(pki):
    assert "service" not in repr(cfg(pki))
