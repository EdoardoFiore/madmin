"""OpenVPN with user name and password, and Active Directory (2.57.0): a real
OpenVPN client in a namespace, a real domain controller (Samba AD) in another.
The accounts blocked here or disabled in the directory lose the VPN and the
panel at once."""
import base64
import hashlib
import hmac
import re
import time

import pytest

from madmin_client import login, request, restart_madmin, sh, wait_for, wait_healthy
from test_installed import OVPN_HOST, OVPN_PEER_CONF, OVPN_PEER_PID, _db, _ovpn_connected, ovpn_ns  # noqa: F401

BASE = "/api/modules/openvpn/instances"
LOG = "/var/log/openvpn/e2e-peer.log"
CREDS = "/etc/openvpn/e2e-peer.auth"
LOCAL_PW = "Local-Person-2026!"

AD_NS, AD_HOST, AD_IP, AD_DIR = "adc", "10.193.0.1", "10.193.0.2", "/var/lib/e2e-ad"
AD_CONF = f"{AD_DIR}/etc/smb.conf"
ADMIN_PW, SVC_PW, USER_PW = "Adm1n-e2e-2026!", "Svc-e2e-2026!", "User-e2e-2026!"


@pytest.fixture(scope="module")
def token():
    wait_healthy()
    tok = login()
    if request("GET", BASE, token=tok)[0] == 404:  # run alone: nobody activated it
        status, out = request("POST", "/api/modules/openvpn/activate", token=tok, timeout=600)
        assert status == 200, out
        restart_madmin()  # loads its routes
    return tok


def _write(path, text):
    import subprocess
    subprocess.run(["sudo", "-n", "tee", path], input=text, text=True, capture_output=True, check=True)
    sh("chmod", "600", path)


class Peer:
    """The OpenVPN client: a profile from the API and typed credentials."""

    def __init__(self, iid, name, token):
        self.iid, self.name, self.token = iid, name, token

    def connect(self, user, password, code=None):
        """`code`: sent as the client does after asking for it (static-challenge)."""
        self.stop()
        status, profile = request("GET", f"{BASE}/{self.iid}/clients/{self.name}/config", token=self.token)
        assert status == 200 and "\nauth-user-pass" in profile and "auth-nocache" in profile, profile
        if code is not None:
            assert '\nstatic-challenge "Authenticator code" 1\n' in profile, profile
            password = "SCRV1:" + ":".join(base64.b64encode(v.encode()).decode() for v in (password, code))
        _write(CREDS, f"{user}\n{password}\n")
        # without the directive: there is nobody to type
        _write(OVPN_PEER_CONF, "".join(li for li in profile.splitlines(True) if not li.startswith("static-challenge")))
        sh("rm", "-f", LOG)
        sh("ip", "netns", "exec", "ovc", "openvpn", "--config", OVPN_PEER_CONF, "--auth-user-pass", CREDS,
           "--connect-retry", "1", "2", "--daemon", "e2e-peer", "--writepid", OVPN_PEER_PID, "--log", LOG)

    def stop(self):
        sh("sh", "-c", f"[ -f {OVPN_PEER_PID} ] && kill $(cat {OVPN_PEER_PID}); rm -f {OVPN_PEER_PID}", check=False)
        time.sleep(1)

    def signal(self, name):
        sh("sh", "-c", f"kill -{name} $(cat {OVPN_PEER_PID})")

    def log(self):
        return sh("cat", LOG, check=False).stdout

    def connected(self):
        return _ovpn_connected(BASE, self.iid, self.name, self.token)

    def wait_up(self):
        try:
            wait_for(self.connected, timeout=60, what=f"{self.name} connected")
        except AssertionError:
            print(self.log())
            for unit in (f"openvpn-server@{self.iid}", "madmind"):
                print(sh("journalctl", "-u", unit, "-n", "60", "--no-pager", check=False).stdout)
            raise

    def wait_refused(self, text, was_up=False):
        """`was_up`: a session was open before. The client keeps its interface while
        it tries again, and the server may still list that session (ping timeout)."""
        try:
            wait_for(lambda: text in self.log(), timeout=60, what=f"{text!r} in the client's log")
        except AssertionError:
            print(self.log())
            raise
        assert was_up or "10.194.0." not in sh("ip", "-n", "ovc", "-4", "addr").stdout, self.log()
        assert was_up or not self.connected(), self.log()


@pytest.fixture
def server(token, ovpn_ns):  # noqa: F811
    status, inst = request("POST", BASE, {"name": "e2eusers", "port": 51197, "subnet": "10.194.0.0/24",
                                          "tunnel_mode": "split", "routes": [{"network": "192.168.74.0/24"}]},
                           token=token, timeout=600)
    assert status == 201, inst
    iid = inst["id"]
    try:
        status, out = request("PATCH", f"{BASE}/{iid}", {"endpoint": OVPN_HOST, "auth_mode": "cert_password"},
                              token=token)
        assert status == 200, out
        status, out = request("POST", f"{BASE}/{iid}/start", token=token, timeout=180)
        assert status == 200 and out["status"] == "running", out
        yield iid
    finally:
        sh("rm", "-f", CREDS, check=False)
        request("DELETE", f"{BASE}/{iid}", token=token, timeout=180)


def test_local_account(token, server):
    conf = sh("cat", f"/etc/openvpn/server/{server}.conf").stdout
    assert "management-client-auth" in conf and "auth-gen-token" in conf, conf
    status, person = request("POST", "/api/identity/accounts", {"login": "e2e.anna", "password": LOCAL_PW},
                             token=token)
    assert status == 201 and person["state"] == "ok", person
    try:
        status, out = request("POST", f"{BASE}/{server}/clients", {"name": "anna-pc", "account_id": person["id"]},
                              token=token, timeout=300)
        assert status == 201 and out["account"]["login"] == "e2e.anna", out
        status, out = request("POST", f"{BASE}/{server}/clients", {"name": "nobody"}, token=token, timeout=300)
        assert status == 201, out

        peer = Peer(server, "anna-pc", token)
        peer.connect("e2e.anna", "wrong")
        peer.wait_refused("wrong user name or password")
        peer.connect("someone.else", LOCAL_PW)
        peer.wait_refused("wrong user name or password")
        # a client of nobody does not get in with somebody's password
        other = Peer(server, "nobody", token)
        other.connect("e2e.anna", LOCAL_PW)
        other.wait_refused("no account for this client")

        peer.connect("E2E.Anna", LOCAL_PW)
        peer.wait_up()
        ping = sh("ip", "netns", "exec", "ovc", "ping", "-c2", "-W2", "10.194.0.1", check=False)
        assert ping.returncode == 0, ping.stdout + ping.stderr

        # the backend restarts: the session stays, and a reconnection gets in
        # with the token (the password in the file is wrong by now)
        restart_madmin()
        assert peer.connected()
        _write(CREDS, "e2e.anna\nwrong\n")
        peer.signal("USR1")
        time.sleep(3)
        peer.wait_up()
        assert "AUTH_FAILED" not in peer.log(), peer.log()

        # madmind restarts (its management connection too): asked again after
        sh("systemctl", "restart", "madmind")
        wait_healthy()
        wait_for(peer.connected, timeout=60, what="anna-pc after madmind restarted")

        # blocked: disconnected now, and the token opens nothing
        status, out = request("PATCH", f"/api/identity/accounts/{person['id']}", {"enabled": False}, token=token)
        assert status == 200 and out["state"] == "blocked", out
        wait_for(lambda: not peer.connected(), timeout=20, what="anna-pc disconnected")
        # (the client is not told and would try again after its ping timeout)
        peer.signal("USR1")
        peer.wait_refused("AUTH_FAILED", was_up=True)
        assert not peer.connected()

        # allowed again: with the password, not with what was open before
        request("PATCH", f"/api/identity/accounts/{person['id']}", {"enabled": True}, token=token)
        peer.connect("e2e.anna", LOCAL_PW)
        peer.wait_up()

        # new password while this device is off, then a login from another one:
        # the token it still has must not open anything again
        peer.signal("STOP")
        new_pw = LOCAL_PW + "-new"
        status, out = request("PATCH", f"/api/identity/accounts/{person['id']}", {"password": new_pw}, token=token)
        assert status == 200, out
        assert _db(f"SELECT count(*) FROM identity_login WHERE account_id = '{person['id']}'")[:1] == ["0"]
        _db(f"UPDATE identity_account SET password_ok_at = now() WHERE id = '{person['id']}' RETURNING id")
        peer.signal("CONT")
        peer.signal("USR1")
        peer.wait_refused("AUTH_FAILED", was_up=True)
        peer.connect("e2e.anna", new_pw)
        peer.wait_up()

        # no password in any log
        for unit in ("madmin", "madmind", f"openvpn-server@{server}"):
            text = sh("journalctl", "-u", unit, "--no-pager", "-o", "cat").stdout
            assert LOCAL_PW not in "\n".join(li for li in text.splitlines() if "sqlalchemy" not in li), unit

        # certificate only again: the profile and the server ask nothing
        status, out = request("PATCH", f"{BASE}/{server}", {"auth_mode": "cert"}, token=token)
        assert status == 200, out
        assert "management-client-auth" not in sh("cat", f"/etc/openvpn/server/{server}.conf").stdout
        status, profile = request("GET", f"{BASE}/{server}/clients/anna-pc/config", token=token)
        assert status == 200 and "auth-user-pass" not in profile
        peer.stop()
    finally:
        status, out = request("DELETE", f"/api/identity/accounts/{person['id']}", token=token)
        assert status == 204, out


def _code(secret, offset=0):
    mac = hmac.new(base64.b32decode(secret), (int(time.time()) // 30 + offset).to_bytes(8, "big"), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(int.from_bytes(mac[at:at + 4], 'big') & 0x7FFFFFFF) % 10**6:06d}"


def test_one_time_codes(token, server):
    """The code of an authenticator app besides the password: set up from the
    download link, asked at the login, not at the reconnections."""
    status, person = request("POST", "/api/identity/accounts", {"login": "e2e.totp", "password": LOCAL_PW}, token=token)
    assert status == 201 and person["totp"] == "none", person
    account = f"/api/identity/accounts/{person['id']}"
    peer = Peer(server, "totp-pc", token)

    def state():
        return next(a["totp"] for a in request("GET", "/api/identity/accounts?q=e2e.totp", token=token)[1])

    def page():
        status, text = request("GET", "/api/modules/openvpn/download/e2e-totp")
        assert status == 200, text
        found = re.search(r'id="totp-secret">([A-Z2-7]+)<', text)
        return found and found.group(1)
    try:
        status, client = request("POST", f"{BASE}/{server}/clients",
                                 {"name": "totp-pc", "account_id": person["id"]}, token=token, timeout=300)
        assert status == 201, client
        _db("INSERT INTO ovpn_magic_token (token, client_id, created_at, expires_at) "
            f"VALUES ('e2e-totp', '{client['id']}', now(), now() + interval '1 day') RETURNING token")
        assert page() is None  # not asked for
        status, out = request("PATCH", f"{BASE}/{server}", {"require_totp": True}, token=token)
        assert status == 200, out
        peer.connect("e2e.totp", LOCAL_PW)
        peer.wait_refused("one-time codes not set up")
        secret = page()
        assert secret and page() == secret and state() == "pending"
        peer.connect("e2e.totp", LOCAL_PW)  # an old profile
        peer.wait_refused("one-time code required")
        peer.connect("e2e.totp", LOCAL_PW, _code(secret, 9))
        peer.wait_refused("wrong user name, password or code")
        peer.connect("e2e.totp", "wrong", _code(secret))
        peer.wait_refused("wrong user name, password or code")
        used = _code(secret)
        peer.connect("e2e.totp", LOCAL_PW, used)
        peer.wait_up()
        assert state() == "on" and page() is None

        peer.signal("USR1")  # with the token
        time.sleep(3)
        peer.wait_up()
        peer.connect("e2e.totp", LOCAL_PW, used)
        peer.wait_refused("wrong user name, password or code", was_up=True)
        time.sleep(31)
        peer.connect("e2e.totp", LOCAL_PW, _code(secret))
        peer.wait_up()

        # phone lost: out, and set up again
        assert request("DELETE", f"{account}/totp", token=token)[0] == 204
        wait_for(lambda: not peer.connected(), timeout=20, what="totp-pc disconnected")
        assert state() == "none" and page() not in (None, secret)
        status, shown = request("POST", f"{account}/totp", token=token)
        assert status == 200 and shown["secret"] == page(), shown

        # no longer asked: the profile that asks for it still works
        peer.stop()
        status, profile = request("GET", f"{BASE}/{server}/clients/totp-pc/config", token=token)
        assert status == 200 and "static-challenge" in profile
        assert request("PATCH", f"{BASE}/{server}", {"require_totp": False}, token=token)[0] == 200
        assert "static-challenge" not in request("GET", f"{BASE}/{server}/clients/totp-pc/config", token=token)[1]
        peer.connect("e2e.totp", LOCAL_PW)
        peer.wait_up()
        for unit in ("madmin", "madmind", f"openvpn-server@{server}"):
            assert shown["secret"] not in sh("journalctl", "-u", unit, "--no-pager", "-o", "cat").stdout, unit
    finally:
        peer.stop()
        request("DELETE", account, token=token)


# --- Active Directory ----------------------------------------------------------------

def samba(*args, check=True):
    return sh("samba-tool", *args, "-s", AD_CONF, check=check)


def _ad_cleanup():
    sh("systemctl", "stop", "e2e-samba", check=False)
    sh("systemctl", "reset-failed", "e2e-samba", check=False)
    sh("ip", "netns", "del", AD_NS, check=False)
    sh("ip", "link", "del", "e2ead", check=False)
    sh("rm", "-rf", AD_DIR, check=False)


@pytest.fixture(scope="module")
def ad():
    """The domain acme.test on a controller of its own, with a company CA."""
    _ad_cleanup()
    sh("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", "samba-ad-dc", "winbind", "ldb-tools")
    for unit in ("samba-ad-dc", "smbd", "nmbd", "winbind"):
        sh("systemctl", "disable", "--now", unit, check=False)
    sh("ip", "netns", "add", AD_NS)
    sh("ip", "link", "add", "e2ead", "type", "veth", "peer", "name", "eth0", "netns", AD_NS)
    sh("ip", "addr", "add", f"{AD_HOST}/24", "dev", "e2ead")
    sh("ip", "link", "set", "e2ead", "up")
    for cmd in (["addr", "add", f"{AD_IP}/24", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"]):
        sh("ip", "netns", "exec", AD_NS, "ip", *cmd)
    sh("mkdir", "-p", AD_DIR)
    sh("samba-tool", "domain", "provision", "--realm=ACME.TEST", "--domain=ACME", f"--adminpass={ADMIN_PW}",
       "--server-role=dc", "--dns-backend=SAMBA_INTERNAL", f"--targetdir={AD_DIR}", "--host-name=dc1",
       f"--host-ip={AD_IP}", "--option=interfaces=lo eth0", "--option=bind interfaces only=yes")
    tls = f"{AD_DIR}/private/tls"
    sh("sh", "-ec", f"""mkdir -p {tls}; cd {tls}
        openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj '/CN=ACME Root CA' -keyout ca.key -out ca.pem
        openssl req -newkey rsa:2048 -nodes -subj '/CN=dc1.acme.test' -keyout key.pem -out dc.csr
        printf 'subjectAltName=DNS:dc1.acme.test\\nbasicConstraints=CA:FALSE\\n' > ext
        openssl x509 -req -in dc.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out leaf.pem
        cp leaf.pem cert.pem; chmod 600 key.pem""")
    samba("user", "create", "svc-madmin", SVC_PW)
    samba("user", "create", "mrossi", USER_PW, "--given-name=Mario", "--surname=Rossi", "--mail-address=m@acme.test")
    samba("user", "create", "lverdi", USER_PW, "--given-name=Luca", "--surname=Verdi")
    samba("group", "add", "VPN")
    samba("group", "add", "Accounting")
    samba("group", "addmembers", "Accounting", "mrossi")
    samba("group", "addmembers", "VPN", "Accounting")  # nested
    _ad_start()
    yield sh("cat", f"{tls}/ca.pem").stdout
    _ad_cleanup()


def _ad_start():
    sh("systemd-run", "--unit", "e2e-samba", "--collect", "ip", "netns", "exec", AD_NS, "samba", "-F", "-s", AD_CONF)
    try:
        wait_for(lambda: sh("sh", "-c", f"openssl s_client -connect {AD_IP}:636 </dev/null 2>/dev/null | grep -q BEGIN",
                            check=False).returncode == 0, timeout=90, what="LDAPS of the controller")
    except AssertionError:
        print(sh("journalctl", "-u", "e2e-samba", "-n", "80", "--no-pager", check=False).stdout)
        raise


@pytest.fixture(scope="module")
def provider(token, ad):
    status, out = request("POST", "/api/identity/providers/discover", {"domain": "acme.test", "dns_server": AD_IP},
                          token=token)
    assert status == 200 and out["servers"] == ["dc1.acme.test"], out
    status, shown = request("POST", "/api/identity/providers/certificate",
                            {"server": "dc1.acme.test", "dns_server": AD_IP}, token=token)
    assert status == 200 and shown["certificates"][0]["subject"] == "CN=dc1.acme.test", shown

    settings = {"name": "ACME", "domain": "acme.test", "servers": out["servers"], "dns_server": AD_IP,
                "bind_user": "svc-madmin", "bind_password": SVC_PW}
    status, out = request("POST", "/api/identity/providers", settings, token=token)
    assert status == 502 and "certificat" in out["detail"], out  # no CA: not trusted
    status, out = request("POST", "/api/identity/providers", {**settings, "ca_pem": ad, "bind_password": "no"},
                          token=token)
    assert status == 502, out
    for tls in ("starttls", "ldaps"):
        status, out = request("POST", "/api/identity/providers/test", {**settings, "ca_pem": ad, "tls": tls},
                              token=token)
        assert status == 200 and out["base"] == "DC=acme,DC=test", out
    status, p = request("POST", "/api/identity/providers", {**settings, "ca_pem": ad}, token=token)
    assert status == 201 and "bind_password" not in p, p
    yield p
    status, out = request("DELETE", f"/api/identity/providers/{p['id']}", token=token, timeout=180)
    assert status == 204, out


def _search(token, provider, **params):
    import urllib.parse
    q = urllib.parse.urlencode({"provider_id": provider["id"], **params})
    status, out = request("GET", f"/api/identity/directory/users?{q}", token=token)
    assert status == 200, out
    return {u["login"]: u for u in out["users"]}


def test_directory_search(token, provider):
    assert list(_search(token, provider, q="ross")) == ["mrossi"]
    assert _search(token, provider, q="*)(objectClass=*") == {}
    status, out = request("GET", f"/api/identity/directory/groups?provider_id={provider['id']}&q=VPN", token=token)
    assert status == 200 and [g["name"] for g in out["groups"]] == ["VPN"], out
    # through a nested group, and the primary group
    assert list(_search(token, provider, group=out["groups"][0]["subject"])) == ["mrossi"]
    status, out = request("GET", f"/api/identity/directory/groups?provider_id={provider['id']}&q=Domain+Users",
                          token=token)
    assert {"mrossi", "lverdi"} <= set(_search(token, provider, group=out["groups"][0]["subject"]))


def test_directory_people_on_the_vpn(token, provider, server):
    mario = _search(token, provider, q="mrossi")["mrossi"]
    status, out = request("POST", f"{BASE}/{server}/clients/from-directory",
                          {"provider_id": provider["id"], "subjects": [mario["subject"]]}, token=token, timeout=300)
    assert status == 201 and out["created"] == ["mrossi"], out
    status, again = request("POST", f"{BASE}/{server}/clients/from-directory",
                            {"provider_id": provider["id"], "subjects": [mario["subject"]]}, token=token, timeout=300)
    assert status == 201 and again["created"] == [] and again["skipped"] == ["mrossi"], again
    account = _search(token, provider, q="mrossi")["mrossi"]["account_id"]

    peer = Peer(server, "mrossi", token)
    peer.connect("ACME\\mrossi", "wrong")
    peer.wait_refused("wrong user name or password")
    peer.connect("mrossi@acme.test", USER_PW)
    peer.wait_up()
    try:
        # disabled in the directory: out at the next check, and not back in
        samba("user", "disable", "mrossi")
        status, out = request("POST", f"/api/identity/accounts/{account}/check", token=token)
        assert status == 200 and out["state"] == "disabled", out
        wait_for(lambda: not peer.connected(), timeout=20, what="mrossi disconnected")
        peer.connect("mrossi", USER_PW)
        peer.wait_refused("account disabled")
    finally:
        samba("user", "enable", "mrossi")

    # the directory does not answer: open sessions stay, new logins wait
    peer.connect("mrossi", USER_PW)
    peer.wait_up()
    sh("systemctl", "stop", "e2e-samba")
    try:
        status, out = request("POST", f"/api/identity/accounts/{account}/check", token=token)
        assert status == 502, out
        assert peer.connected()
        peer.signal("USR1")  # the token is enough
        time.sleep(3)
        peer.wait_up()
        peer.connect("mrossi", USER_PW)
        peer.wait_refused("authentication service not available", was_up=True)
    finally:
        _ad_start()
    peer.stop()


def test_access_profile(token, provider, server):
    """Who is in the group gets a client and its firewall group; who leaves is
    out at once, and coming back needs nothing new."""
    status, group = request("POST", f"{BASE}/{server}/groups", {"name": "acc"}, token=token)
    assert status in (200, 201), group
    q = f"/api/identity/directory/groups?provider_id={provider['id']}&q=VPN"
    vpn = request("GET", q, token=token)[1]["groups"][0]
    members = {"provider_id": provider["id"], "groups": [{"subject": vpn["subject"], "name": vpn["name"]}]}
    offered = request("GET", "/api/identity/profiles/resources", token=token)[1]
    item = next(i for o in offered if o["module"] == "openvpn" for i in o["items"] if i["id"] == server)
    assert item["unavailable"] is None and [r["id"] for r in item["roles"]] == [group["id"]], offered
    status, seen = request("POST", "/api/identity/profiles/preview", members, token=token)
    assert status == 200 and seen["count"] == 1 and not seen["too_many"], seen

    def clients():
        return {c["name"]: c for c in request("GET", f"{BASE}/{server}/clients", token=token)[1]}

    def check():
        status, out = request("POST", f"/api/identity/providers/{provider['id']}/check", token=token, timeout=120)
        assert status == 200, out

    def in_group():
        return [(m["client_name"], m["managed"])
                for m in request("GET", f"{BASE}/{server}/groups/{group['id']}/members", token=token)[1]]

    body = {**members, "name": "e2e vpn", "grants": [{"module": "openvpn", "resource": server, "role": group["id"]}]}
    status, p = request("POST", "/api/identity/profiles", body, token=token)
    assert status == 201, p
    peer = Peer(server, "mrossi", token)
    try:
        assert request("POST", "/api/identity/profiles", body, token=token)[0] == 409  # same name
        wait_for(lambda: "mrossi" in clients() and in_group(), timeout=60, what="the client of mrossi")
        assert set(clients()) == {"mrossi"} and clients()["mrossi"]["managed"] and in_group() == [("mrossi", True)]
        account = clients()["mrossi"]["account"]["id"]
        # what would come back by itself, or open a hole, is refused
        cid = clients()["mrossi"]["id"]
        assert request("DELETE", f"{BASE}/{server}/groups/{group['id']}/members/{cid}", token=token)[0] == 409
        assert request("DELETE", f"/api/identity/accounts/{account}", token=token)[0] == 409
        assert request("PATCH", f"{BASE}/{server}", {"auth_mode": "cert"}, token=token)[0] == 409
        peer.connect("mrossi", USER_PW)
        peer.wait_up()

        # out of the group (a nested one)
        samba("group", "removemembers", "Accounting", "mrossi")
        check()
        assert clients()["mrossi"]["suspended"] and in_group() == []
        wait_for(lambda: not peer.connected(), timeout=20, what="mrossi disconnected")
        peer.connect("mrossi", USER_PW)
        peer.wait_refused("access to this VPN removed", was_up=True)

        # the directory does not answer: nothing changes
        samba("group", "addmembers", "Accounting", "mrossi")
        sh("systemctl", "stop", "e2e-samba")
        try:
            status, out = request("POST", f"/api/identity/providers/{provider['id']}/check", token=token, timeout=120)
            assert status == 502 and clients()["mrossi"]["suspended"], out
        finally:
            _ad_start()

        # back in: the same client
        check()
        assert set(clients()) == {"mrossi"} and not clients()["mrossi"]["suspended"]
        assert clients()["mrossi"]["id"] == cid and in_group() == [("mrossi", True)]
        peer.connect("mrossi", USER_PW)
        peer.wait_up()

        # the profile goes: suspended; kept by hand: in again
        assert request("DELETE", f"/api/identity/profiles/{p['id']}", token=token, timeout=120)[0] == 204
        assert clients()["mrossi"]["suspended"]
        assert request("PATCH", f"{BASE}/{server}", {"auth_mode": "cert"}, token=token)[0] == 409
        assert request("POST", f"{BASE}/{server}/clients/mrossi/keep", token=token)[0] == 200
        assert not clients()["mrossi"]["managed"]
        peer.connect("mrossi", USER_PW)
        peer.wait_up()

        # a revoked client is not made again
        assert request("DELETE", f"{BASE}/{server}/clients/mrossi", token=token, timeout=120)[0] in (200, 204)
        status, p = request("POST", "/api/identity/profiles", body, token=token)
        assert status == 201, p
        check()
        assert set(clients()) <= {"mrossi"} and all(c["revoked"] for c in clients().values()), clients()
    finally:
        peer.stop()
        samba("group", "addmembers", "Accounting", "mrossi", check=False)
        for x in request("GET", "/api/identity/profiles", token=token)[1]:
            request("DELETE", f"/api/identity/profiles/{x['id']}", token=token, timeout=120)


def _token(username, password):
    return request("POST", "/api/auth/token", {"username": username, "password": password}, form=True)


def test_directory_person_on_the_panel(token, provider):
    luca = _search(token, provider, q="lverdi")["lverdi"]
    status, out = request("POST", "/api/identity/accounts/import",
                          {"provider_id": provider["id"], "subjects": [luca["subject"]]}, token=token)
    assert status == 201 and out[0]["login"] == "lverdi" and out[0]["panel_user"] is None, out
    account = out[0]["id"]
    # an account alone opens nothing
    assert _token("lverdi", USER_PW)[0] == 401
    status, out = request("POST", f"/api/identity/accounts/{account}/panel", {"username": "admin"}, token=token)
    assert status == 400, out  # never joined to a user that exists
    status, out = request("POST", f"/api/identity/accounts/{account}/panel", {}, token=token)
    assert status == 201 and out["panel_user"] == "lverdi", out
    try:
        assert _token("lverdi", "wrong")[0] == 401
        assert _token("lverdi", "")[0] in (401, 422)
        for name in ("lverdi", "ACME\\lverdi", "LVerdi@acme.test"):
            status, out = _token(name, USER_PW)
            assert status == 200 and out["token_type"] == "bearer", (name, out)
        mine = out["access_token"]
        status, me = request("GET", "/api/auth/me", token=mine)
        assert status == 200 and me["is_directory"] and me["permissions"] == [] and not me["is_superuser"], me
        assert request("GET", "/api/auth/users", token=mine)[0] == 403
        assert request("GET", "/api/identity/providers", token=mine)[0] == 403
        status, out = request("PUT", "/api/auth/users/lverdi/permissions", ["firewall.view"], token=token)
        assert status == 200, out
        assert request("GET", "/api/firewall/rules", token=mine)[0] == 200
        # its password is not MADMIN's
        for path, body in (("/api/auth/me/password", {"current_password": USER_PW, "new_password": LOCAL_PW}),):
            assert request("POST", path, body, token=mine)[0] == 400
        assert request("PATCH", "/api/auth/users/lverdi", {"password": LOCAL_PW}, token=token)[0] == 400
        # a person with panel access is removed there first
        assert request("DELETE", f"/api/identity/accounts/{account}", token=token)[0] == 409

        samba("user", "disable", "lverdi")
        status, out = request("POST", f"/api/identity/accounts/{account}/check", token=token)
        assert status == 200 and out["state"] == "disabled", out
        assert request("GET", "/api/auth/me", token=mine)[0] == 401
        assert _token("lverdi", USER_PW)[0] == 401
    finally:
        assert request("DELETE", "/api/auth/users/lverdi", token=token)[0] == 204


def test_last_local_superuser_stays(token):
    status, me = request("GET", "/api/auth/me", token=token)
    status, users = request("GET", "/api/auth/users", token=token)
    if [u for u in users if u["is_superuser"] and u["is_active"] and u["username"] != me["username"]]:
        pytest.skip("another superuser exists")
    status, out = request("PATCH", f"/api/auth/users/{me['username']}", {"is_superuser": False}, token=token)
    assert status == 400, out


def test_accounts_in_a_backup(token, server):
    """An archive brings the people back with the same ids: the modules' clients
    point at them. A download link still open, which no archive holds, does not
    stop the restore of the clients. Last: a restore restarts MADMIN."""
    from test_yy_backup_files import after_restore, export, started
    status, person = request("POST", "/api/identity/accounts", {
        "login": "e2ebackup", "password": LOCAL_PW, "display_name": "Backup"}, token=token)
    assert status == 201, person
    path = None
    try:
        status, client = request("POST", f"{BASE}/{server}/clients",
                                 {"name": "backup-pc", "account_id": person["id"]}, token=token, timeout=300)
        assert status == 201, client
        name, path = export(token)
        assert request("DELETE", f"/api/identity/accounts/{person['id']}", token=token)[0] == 204
        assert _db("INSERT INTO ovpn_magic_token (token, client_id, created_at, expires_at) "
                   "SELECT 'e2e-link', id, now(), now() + interval '1 day' FROM ovpn_client "
                   "WHERE name = 'backup-pc' RETURNING token")[:1] == ["e2e-link"]
        before = started()
        status, out = request("POST", f"/api/backup/restore/{name}", token=token, timeout=600)
        assert status == 200, out
        token = after_restore(before, out)
        found = request("GET", "/api/identity/accounts?q=e2ebackup", token=token)[1]
        assert [(a["id"], a["state"], a["display_name"]) for a in found] == [(person["id"], "ok", "Backup")]
        clients = request("GET", f"{BASE}/{server}/clients", token=token)[1]
        assert [(c["name"], (c["account"] or {}).get("login")) for c in clients] == [("backup-pc", "e2ebackup")]
    finally:
        request("DELETE", f"{BASE}/{server}", token=token, timeout=180)
        request("DELETE", f"/api/identity/accounts/{person['id']}", token=token)
        if path:
            sh("rm", "-f", path)
