"""
Client of madmind's unix socket.

Wire protocol: madmind/crates/madmind-api/src/lib.rs (one JSON object per
line, `hello` first with the protocol version). One connection per call
for now: calls are rare (health, then commits in phase 2) and a broken
connection never outlives a request.

MOCK_MADMIND=true (tests, development without the daemon) answers in
process with the same replies; MOCK_IPTABLES=true implies it (the firewall
is loaded through madmind from 2.11.0).
"""
import asyncio
import itertools
import json
import logging
import os
import time
from typing import Any, Optional

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = 1
SOCKET_PATH = "/run/madmind/madmind.sock"
# A firewall ruleset with large address sets (geo) is one long line
MAX_LINE = 32 << 20
DEFAULT_TIMEOUT = 10.0


class MadmindError(Exception):
    """madmind answered with an error."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class MadmindUnavailable(MadmindError):
    """No answer: the daemon is not running, the socket is missing, a timeout."""

    def __init__(self, message: str):
        super().__init__("unavailable", message)


class MadmindClient:
    def __init__(self, socket_path: str = SOCKET_PATH, client_name: Optional[str] = None,
                 timeout: float = DEFAULT_TIMEOUT):
        self.socket_path = socket_path
        self.client_name = client_name or _client_name()
        self.timeout = timeout
        self._ids = itertools.count(1)

    async def call(self, method: str, params: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        """One call after hello, on its own connection. Returns the result."""
        try:
            return await asyncio.wait_for(self._call(method, params), timeout or self.timeout)
        except asyncio.TimeoutError:
            raise MadmindUnavailable(f"no answer within {timeout or self.timeout}s")
        except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError, BrokenPipeError) as e:
            raise MadmindUnavailable(f"{self.socket_path}: {e}")

    async def health(self) -> dict:
        return await self.call("health")

    async def firewall_compile(self, ruleset: dict) -> dict:
        """The nft script of an IR ruleset (core/firewall/ir.py); changes nothing.
        {script, chains, rules, sets, elements}; MadmindError "invalid" when
        madmind refuses the ruleset."""
        return await self.call("firewall_compile", ruleset, timeout=30.0)

    async def _call(self, method: str, params: Optional[dict]) -> Any:
        reader, writer = await asyncio.open_unix_connection(self.socket_path, limit=MAX_LINE + 1)
        try:
            await self._exchange(reader, writer, "hello",
                                 {"client": self.client_name, "protocol": PROTOCOL_VERSION})
            return await self._exchange(reader, writer, method, params)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _exchange(self, reader, writer, method: str, params: Optional[dict]) -> Any:
        rid = next(self._ids)
        request: dict = {"id": rid, "method": method}
        if params is not None:
            request["params"] = params
        writer.write(json.dumps(request, separators=(",", ":")).encode() + b"\n")
        await writer.drain()
        line = await reader.readline()
        if not line:
            raise MadmindUnavailable("connection closed by madmind")
        try:
            reply = json.loads(line)
        except ValueError:
            raise MadmindError("bad_reply", "reply is not JSON")
        if reply.get("id") != rid:
            raise MadmindError("bad_reply", f"reply id {reply.get('id')} for request {rid}")
        if reply.get("error"):
            err = reply["error"]
            raise MadmindError(str(err.get("code", "unknown")), str(err.get("message", "")))
        return reply.get("result")


# --- Sealed secrets in the mock (the format of madmind's, no encryption) ------------

MOCK_KEY_ID = "6d6f636b6d6f636b"
MOCK_BOOT = "6d6f636b"
# The fields of each call that carry a sealed secret (madmind-api SECRET_FIELDS)
SECRET_FIELDS = (
    ("wg_apply", ("interfaces", "*", "private_key"), "wg_private"),
    ("wg_apply", ("interfaces", "*", "peers", "*", "preshared_key"), "wg_psk"),
    ("ipsec_apply", ("connections", "*", "psk", "secret"), "ipsec_psk"),
    ("ovpn_apply", ("instances", "*", "client", "key"), "ovpn_key"),
    ("ovpn_apply", ("instances", "*", "client", "tls", "key"), "ovpn_tls"),
    ("ovpn_apply", ("instances", "*", "client", "credentials", "password"), "ovpn_password"),
    ("wg_client_config", ("private_key",), "wg_client"),
    ("wg_client_config", ("preshared_key",), "wg_psk"),
    ("ovpn_apply", ("instances", "*", "server", "pki", "key"), "ovpn_server_key"),
    ("ovpn_apply", ("instances", "*", "server", "pki", "tls_crypt_v2"), "ovpn_tls_server"),
    ("pki_issue", ("ca_key",), "ovpn_ca_key"),
    ("pki_crl", ("ca_key",), "ovpn_ca_key"),
    ("ovpn_profile", ("key",), "ovpn_client_key"),
    ("ovpn_profile", ("tls_crypt_v2",), "ovpn_tls_server"),
    ("module_files_write", ("files", "*", "sealed"), "module_file"),
)


def _b64url(b: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _check_secret(kind: str, value: str) -> None:
    import base64
    if not isinstance(value, str) or not value or len(value) > 65536:
        raise MadmindError("invalid", f"{kind}: empty or too long")
    if kind in ("wg_private", "wg_client", "wg_psk"):
        try:
            ok = len(base64.b64decode(value, validate=True)) == 32
        except ValueError:
            ok = False
        if not ok:
            raise MadmindError("invalid", f"{kind}: not a WireGuard key")
        return
    multiline = kind not in ("ipsec_psk", "ovpn_password")
    if any((ord(c) < 32 or ord(c) == 127) and not (multiline and c in "\n\r\t") for c in value):
        raise MadmindError("invalid", f"{kind}: control character")


def _private_file(name: str) -> bool:
    return name.startswith("private/") or name.endswith("/privkey.pem")


def mock_seal(kind: str, value: str, key_id: str = MOCK_KEY_ID) -> str:
    _check_secret(kind, value)
    return f"mms1.{key_id}.{kind}.{_b64url(value.encode())}"


def mock_open(kind: str, sealed, key_id: str = MOCK_KEY_ID) -> str:
    import base64
    parts = sealed.split(".", 3) if isinstance(sealed, str) else []
    if len(parts) != 4 or parts[0] != "mms1":
        raise MadmindError("invalid", "a secret must be sealed")
    if parts[2] != kind:
        raise MadmindError("invalid", f"sealed as {parts[2]}, not {kind}")
    if parts[1] != key_id:
        raise MadmindError("invalid", "sealed with another key")
    return base64.urlsafe_b64decode(parts[3] + "=" * (-len(parts[3]) % 4)).decode()


def _open_at(node, path, kind):
    if not path:
        return mock_open(kind, node) if node is not None else None
    first, rest = path[0], path[1:]
    if first == "*":
        if isinstance(node, list):
            for i, item in enumerate(node):
                node[i] = _open_at(item, rest, kind)
        return node
    if isinstance(node, dict) and first in node:
        node[first] = _open_at(node[first], rest, kind)
    return node


def _wg_public(private_b64: str) -> str:
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw)).decode()


def mock_netplan(params: dict) -> dict:
    """The interface section madmind writes (madmind/src/network.rs), as JSON (valid YAML)."""
    out: dict = {"dhcp4": params["dhcp4"]}
    if params.get("addresses"):
        out["addresses"] = params["addresses"]
    if params.get("gateway"):
        out["routes"] = [{"to": "default", "via": params["gateway"]}]
    if params.get("dns_servers"):
        out["nameservers"] = {"addresses": params["dns_servers"]}
    if params.get("mtu"):
        out["mtu"] = params["mtu"]
    return out


def mock_cron(lines: list, task: dict) -> list:
    """One change of root's crontab (madmind cron.rs), on a list."""
    import shlex
    change = task["change"]
    if change in ("update", "delete", "toggle"):
        i, line = task["index"], task["line"]
        if i >= len(lines) or lines[i] != line:
            raise MadmindError("failed", "the crontab has changed meanwhile: reload it")
    if change in ("add", "update"):
        job = " ".join([task["schedule"], shlex.quote(f"/opt/madmin/cron-scripts/{task['script']}"),
                        *map(shlex.quote, task["args"])])
    if change == "add":
        lines.append(job)
    elif change == "update":
        lines[i] = f"# {job}" if line.startswith("#") else job
    elif change == "delete":
        del lines[i]
    elif change == "toggle":
        if len(line.lstrip("# ").split()) < 6:
            raise MadmindError("failed", "this line is not a job")
        lines[i] = line[1:].strip() if line.startswith("#") else f"# {line}"
    return list(lines)


class MockMadmindClient(MadmindClient):
    """The daemon's replies, in process (MOCK_MADMIND=true). Commit-confirm
    is kept (pending, confirm, rollback, expiry when read) without a kernel."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._started = time.monotonic()
        self.pending_until: Optional[int] = None
        self.last_commit: Optional[dict] = None
        # WireGuard: the interfaces of the last wg_apply, by name
        self.wg: dict[str, dict] = {}
        # Netplan files by name
        self.netplan: dict[str, str] = {}
        # Panel changes (`panel`), root's crontab, captures by id
        self.panel: list[dict] = []
        self.crontab: list[str] = []
        self.captures: dict[int, dict] = {}
        # IPsec: the connections of the last ipsec_apply, by name; initiated ones
        self.ipsec: dict[str, dict] = {}
        self.ipsec_up: set[str] = set()
        # OpenVPN: the instances of the last ovpn_apply, by id
        self.ovpn: dict[str, dict] = {}
        # logins waiting (put there by tests) and the answers they got
        self.ovpn_logins: list[dict] = []
        self.ovpn_answers: list[dict] = []
        # DNS: the last dns_apply, named running or not
        self.dns: Optional[dict] = None
        self.dns_up = False
        # DHCP: the last dhcp_apply, Kea running or not
        self.dhcp: Optional[dict] = None
        self.dhcp_up = False
        # Reverse proxy: the last proxy_apply, nginx-revproxy running or not
        self.proxy: Optional[dict] = None
        self.proxy_up = False
        self.certificates: dict[str, int] = {}      # host id -> unix time of its end
        self.not_renewed: set[str] = set()          # hosts whose certificate came from a backup
        self.module_files: dict[str, dict[str, str]] = {}   # module -> {name: base64}
        self.ovpn_legacy: dict[str, dict] = {}      # instance -> its easy-rsa PKI (ovpn_legacy's reply)
        self.listeners: dict = {"nginx": [], "processes": []}
        # The machine: what host_query answers, the updater's files, the tasks asked
        self.host_output: dict[str, str] = {}
        self.host: dict = {"update": None, "kernel": None, "job": None}
        self.host_tasks: list[dict] = []
        # Events madmind would have recorded (events_read)
        self.events: list[dict] = []
        # Blocked packets madmind would have read from NFLOG (blocked_read)
        self.blocked: list[dict] = []
        # Connections madmind would have recorded when they ended (traffic_read)
        self.traffic: list[dict] = []

    def mock_event(self, kind: str, message: str, *, category: str = "system", level: str = "info",
                   module: Optional[str] = None, obj: Optional[str] = None, data: Optional[dict] = None) -> None:
        self.events.append({"seq": len(self.events) + 1, "ts": int(time.time() * 1000), "category": category,
                            "module": module, "level": level, "kind": kind, "object": obj, "message": message,
                            "data": dict(data or {})})

    def mock_blocked(self, rule: str, src: str, dst: str, *, proto: int = 6, sport: Optional[int] = None,
                     dport: Optional[int] = None, iif: Optional[str] = None, oif: Optional[str] = None,
                     tcp_flags: Optional[str] = None, length: int = 60) -> None:
        p = {"seq": len(self.blocked) + 1, "ts": int(time.time() * 1000), "rule": rule, "family": 4,
             "proto": proto, "src": src, "dst": dst, "len": length}
        for k, v in (("sport", sport), ("dport", dport), ("iif", iif), ("oif", oif), ("tcp_flags", tcp_flags)):
            if v is not None:
                p[k] = v
        self.blocked.append(p)

    def mock_traffic(self, rule: int, src: str, dst: str, *, proto: int = 6, sport: Optional[int] = None,
                     dport: Optional[int] = None, snat: Optional[str] = None, dnat: Optional[str] = None,
                     bytes_out: int = 0, bytes_in: int = 0, seconds: float = 1.0) -> None:
        end = int(time.time() * 1000)
        r = {"seq": len(self.traffic) + 1, "start": end - int(seconds * 1000), "end": end, "rule": rule,
             "proto": proto, "src": src, "dst": dst, "packets_out": 1, "bytes_out": bytes_out, "packets_in": 1,
             "bytes_in": bytes_in, "replied": True, "offloaded": False}
        for k, v in (("sport", sport), ("dport", dport), ("snat", snat), ("dnat", dnat)):
            if v is not None:
                r[k] = v
        self.traffic.append(r)

    def _capture(self, method: str, p: dict) -> Any:
        """Two packets a second, so the panel can be tried without root."""
        import base64
        if method == "capture_start":
            cid = len(self.captures) + 1
            self.captures[cid] = {**p, "started": time.monotonic(), "ended": None, "end": None}
            return {"id": cid}
        c = self.captures.get(p["id"])
        if c is None:
            raise MadmindError("failed", "no such capture")
        elapsed = min((c["ended"] or time.monotonic()) - c["started"], c["duration"])
        packets = min(int(elapsed * 2) + 1, c["packets"])
        if c["end"] is None:
            c["end"] = ("count" if packets == c["packets"] else "duration" if elapsed >= c["duration"]
                        else "stopped" if method in ("capture_stop", "capture_delete") else None)
            c["ended"] = time.monotonic() if c["end"] else None
        pcap = b"\xd4\xc3\xb2\xa1".ljust(24, b"\0") + b"\0" * packets
        if method == "capture_delete":
            self.captures.pop(p["id"])
        if method == "capture_read":
            new = range(min(p["after"], packets) + 1, packets + 1)
            return {"lines": [f"12:00:00.{n:06d} IP 192.168.1.{10 + n % 5}.{40000 + n} > 1.1.1.1.443: "
                              f"Flags [P.], seq {n}, length 64" for n in new],
                    "next": packets, "lost": 0, "packets": packets, "bytes": len(pcap), "end": c["end"],
                    "error": None}
        if method == "capture_fetch":
            if not c["end"]:
                raise MadmindError("failed", "the capture is still running")
            return {"data": base64.b64encode(pcap[p["offset"]:][:1 << 20]).decode(), "size": len(pcap)}
        return None

    def _end(self, outcome: str, reason: str) -> None:
        self.pending_until = None
        self.last_commit = {"outcome": outcome, "reason": reason, "at": int(time.time())}

    def _expire(self) -> None:
        if self.pending_until is not None and time.time() >= self.pending_until:
            self._end("rolled_back", "timeout")

    async def call(self, method: str, params: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        self._expire()
        if any(m == method for m, _, _ in SECRET_FIELDS) and params is not None:
            # madmind opens the sealed fields (a value not sealed is refused)
            import copy
            params = copy.deepcopy(params)
            for m, path, kind in SECRET_FIELDS:
                if m == method:
                    _open_at(params, path, kind)
        if method == "events_read":
            # events recorded by tests (mock_events), numbered from 1
            p = params or {}
            after = int(p.get("after") or 0) if p.get("boot") == MOCK_BOOT else 0
            new = [e for e in self.events if e["seq"] > after][:int(p.get("max") or 1000)]
            return {"boot": MOCK_BOOT, "events": new, "next": new[-1]["seq"] if new else min(after, len(self.events)),
                    "lost": 0}
        if method == "traffic_read":
            p = params or {}
            after = int(p.get("after") or 0) if p.get("boot") == MOCK_BOOT else 0
            new = [x for x in self.traffic if x["seq"] > after][:int(p.get("max") or 1000)]
            return {"boot": MOCK_BOOT, "records": new,
                    "next": new[-1]["seq"] if new else min(after, len(self.traffic)), "lost": 0, "kernel_lost": 0,
                    "accounting": True, "timestamps": True}
        if method == "blocked_read":
            p = params or {}
            after = int(p.get("after") or 0) if p.get("boot") == MOCK_BOOT else 0
            new = [x for x in self.blocked if x["seq"] > after][:int(p.get("max") or 1000)]
            return {"boot": MOCK_BOOT, "packets": new,
                    "next": new[-1]["seq"] if new else min(after, len(self.blocked)), "lost": 0, "kernel_lost": 0}
        if method == "secret_info":
            return {"key_id": MOCK_KEY_ID}
        if method == "secret_export_key":
            return {"key_id": MOCK_KEY_ID, "key": _b64url(b"mock")}
        if method in ("secret_generate", "secret_seal"):
            import base64
            kind = (params or {}).get("kind", "")
            if method == "secret_generate":
                if kind not in ("wg_private", "wg_client", "wg_psk"):
                    raise MadmindError("failed", f"{kind} is not generated here")
                value = base64.b64encode(os.urandom(32)).decode()
            else:
                value = (params or {}).get("value", "")
            sealed = mock_seal(kind, value)
            return {"sealed": sealed, "public": _wg_public(value) if kind in ("wg_private", "wg_client") else None}
        if method == "secret_reseal":
            other = (params or {}).get("key_id", "")
            out = []
            for v in (params or {}).get("values", []):
                parts = v.split(".", 3) if isinstance(v, str) else []
                if len(parts) != 4 or parts[0] != "mms1":
                    out.append(None)
                elif parts[1] == MOCK_KEY_ID:
                    out.append(v)
                elif parts[1] == other:
                    try:
                        out.append(mock_seal(parts[2], mock_open(parts[2], v, other)))
                    except MadmindError:
                        out.append(None)
                else:
                    out.append(None)
            return {"values": out}
        if method in ("pki_create_ca", "pki_issue"):
            # PEM-shaped placeholders: no X.509 in process
            p = params or {}
            serial = os.urandom(16).hex().upper()
            usage = p.get("usage", "ca") if method == "pki_issue" else "ca"
            kind = {"ca": "ovpn_ca_key", "server": "ovpn_server_key", "client": "ovpn_client_key"}[usage]
            return {"cert": f"-----BEGIN CERTIFICATE-----\nMOCK{usage.upper()}{serial}\n-----END CERTIFICATE-----\n",
                    "key": mock_seal(kind, f"-----BEGIN PRIVATE KEY-----\nMOCK{serial}\n-----END PRIVATE KEY-----"),
                    "serial": serial, "not_after": int(time.time()) + 86400 * int(p.get("days", 1)),
                    "fingerprint": ":".join([serial[i:i + 2] for i in range(0, 32, 2)] * 2)}
        if method == "pki_crl":
            p = params or {}
            serials = ",".join(r["serial"] for r in p.get("revoked", []))
            return {"crl": f"-----BEGIN X509 CRL-----\nMOCK{p.get('number', 0)}:{serials}\n-----END X509 CRL-----\n",
                    "next_update": int(time.time()) + 86400 * int(p.get("days", 1))}
        if method == "pki_tls_server":
            return {"sealed": mock_seal("ovpn_tls_server", "-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
                                        f"{os.urandom(8).hex()}\n-----END OpenVPN tls-crypt-v2 server key-----"),
                    "public": None}
        if method == "ovpn_profile":
            p = params or {}
            blocks = "".join(f"<{t}>\n{str(v).strip()}\n</{t}>\n" for t, v in (
                ("ca", p["ca"]), ("cert", p["cert"]), ("key", p["key"]),
                ("tls-crypt-v2", "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nMOCK\n"
                                 "-----END OpenVPN tls-crypt-v2 client key-----")))
            return {"config": f"# Client: {p['name']}\nclient\ndev tun\nproto {p['proto']}\n"
                              f"remote {p['remote']} {p['port']}\nremote-cert-tls server\ncipher {p['cipher']}\n"
                              f"auth {p['auth']}\ntls-version-min {p['tls_version_min']}\n"
                              f"{'auth-user-pass' + chr(10) if p.get('auth_user_pass') else ''}"
                              f"{'static-challenge x 1' + chr(10) if p.get('static_challenge') else ''}{blocks}"}
        if method == "wg_client_config":
            p = params or {}
            c = f"[Interface]\nPrivateKey = {p['private_key']}\nAddress = {p['address']}\n"
            if (p.get("dns") or "").strip():
                c += f"DNS = {p['dns']}\n"
            c += f"\n[Peer]\nPublicKey = {p['peer_public_key']}\n"
            if p.get("preshared_key"):
                c += f"PresharedKey = {p['preshared_key']}\n"
            c += (f"AllowedIPs = {p['allowed_ips']}\nEndpoint = {p['endpoint']}\n"
                  f"PersistentKeepalive = {p.get('keepalive', 25)}\n")
            return {"config": c}
        if method == "hello":
            return {"daemon": "mock", "protocol": PROTOCOL_VERSION}
        if method == "health":
            return {"status": "ok", "uptime_s": int(time.monotonic() - self._started), "pid": os.getpid()}
        if method == "firewall_compile":
            # No compiler in process: the counts, and a script that says so
            ruleset = params or {}
            chains = ruleset.get("chains", [])
            sets = ruleset.get("sets", [])
            return {
                "script": "# mock madmind: no nft script\n",
                "chains": len(chains),
                "rules": sum(len(c.get("rules", [])) for c in chains),
                "sets": len(sets),
                "elements": sum(len(s.get("elements", [])) for s in sets),
            }
        if method in ("firewall_apply", "firewall_apply_pending"):
            ruleset = (params or {}).get("ruleset", {}) if method == "firewall_apply_pending" else (params or {})
            if method == "firewall_apply_pending":
                self.pending_until = int(time.time()) + int((params or {}).get("confirm_timeout", 120))
            chains = ruleset.get("chains", [])
            sets = ruleset.get("sets", [])
            return {"changed": True, "chains": len(chains), "rules": sum(len(c.get("rules", [])) for c in chains),
                    "sets": len(sets), "elements": sum(len(s.get("elements", [])) for s in sets),
                    "pending_until": self.pending_until}
        if method == "firewall_confirm":
            if self.pending_until is None:
                return {"confirmed": False}
            self._end("confirmed", "request")
            return {"confirmed": True}
        if method == "firewall_rollback":
            if self.pending_until is None:
                return {"rolled_back": False}
            self._end("rolled_back", "request")
            return {"rolled_back": True}
        if method == "firewall_clear":
            return {"removed": False}
        if method == "firewall_counters":
            return {"rules": []}
        if method == "module_task":
            return {"done": [], "warnings": []}
        if method == "module_files_read":
            files = self.module_files.get(params["module"], {})
            return {"warnings": [], "files": [
                {"name": n, **({"sealed": mock_seal("module_file", c)} if _private_file(n) else {"content": c})}
                for n, c in sorted(files.items())]}
        if method == "module_files_write":
            for f in params["files"]:
                if ".." in f["name"] or ("sealed" in f) != _private_file(f["name"]):
                    raise MadmindError("invalid", f"{f['name']}: not a file of the module")
            have = self.module_files.setdefault(params["module"], {})
            new = {f["name"]: f.get("sealed") or f["content"]
                   for f in params["files"]}
            written = [n for n, c in new.items() if have.get(n) != c]
            have.update(new)
            return {"written": written, "warnings": []}
        if method == "ovpn_legacy":
            empty = {"ca": None, "cert": None, "index": None, "ca_key": None, "key": None, "tls_crypt_v2": None,
                     "clients": [], "removed": False}
            if params["action"] == "read":
                return {**empty, **self.ovpn_legacy.get(params["id"], {})}
            return {**empty, "removed": self.ovpn_legacy.pop(params["id"], None) is not None}
        if method == "netplan_set":
            name = f"99-madmin-{params['interface']}.yaml"
            content = json.dumps({"network": {"version": 2, "ethernets": {params["interface"]: mock_netplan(params)}}})
            changed = self.netplan.get(name) != content
            self.netplan[name] = content
            return {"changed": changed}
        if method == "netplan_delete":
            return {"changed": self.netplan.pop(f"99-madmin-{params['interface']}.yaml", None) is not None}
        if method == "netplan_read":
            return {"files": [{"name": n, "content": c} for n, c in sorted(self.netplan.items())], "withheld": []}
        if method in ("netplan_apply", "madmin_restart"):
            return None
        if method == "pool_addresses":
            return {"failed": []}
        if method == "panel":
            changed = params["change"] != "setup"
            if changed:
                self.panel.append(params)
            return {"changed": changed}
        if method == "cron":
            return {"lines": mock_cron(self.crontab, params)}
        if method == "capture_check":
            return None
        if method.startswith("capture_"):
            return self._capture(method, params)
        if method == "sessions_list":
            return {"total": 0, "truncated": False, "sessions": []}
        if method == "sessions_select":
            return {"selected": 0, "uncertain": 0, "protected": 0, "closed": 0, "samples": []}
        if method == "sessions_close":
            return {"closed": 0, "gone": len((params or {}).get("sessions", []))}
        if method == "firewall_trace":
            return {"hook": "input", "steps": [], "notes": ["mock"],
                    "decision": {"decision": "uncertain", "hook": "input", "chain": "input"}}
        if method == "firewall_shadow":
            return {"findings": []}
        if method == "wg_apply":
            wanted = {i["name"]: i for i in (params or {}).get("interfaces", [])}
            reply = {"created": [n for n in wanted if n not in self.wg],
                     "updated": [n for n in wanted if n in self.wg and self.wg[n] != wanted[n]],
                     "removed": [n for n in self.wg if n not in wanted], "errors": []}
            self.wg = wanted
            return reply
        if method == "wg_status":
            return {"interfaces": [
                {"name": n, "up": True, "listen_port": i.get("listen_port"),
                 "peers": [{"public_key": p["public_key"], "allowed_ips": p.get("allowed_ips", []),
                            "endpoint": p.get("endpoint"), "last_handshake": 0, "rx_bytes": 0, "tx_bytes": 0}
                           for p in i.get("peers", [])]}
                for n, i in self.wg.items()]}
        if method == "ipsec_apply":
            wanted = {c["name"]: c for c in (params or {}).get("connections", [])}
            reply = {"loaded": sorted(n for n in wanted if self.ipsec.get(n) != wanted[n]),
                     "unloaded": sorted(n for n in self.ipsec if n not in wanted),
                     "deferred": False, "errors": []}
            self.ipsec = wanted
            self.ipsec_up &= set(wanted)
            return reply
        if method in ("ipsec_initiate", "ipsec_terminate"):
            name = (params or {}).get("ike", "")
            if name not in self.ipsec:
                return {"success": False, "error": f"IKE_SA config '{name}' not found", "log": []}
            if method == "ipsec_initiate":
                self.ipsec_up.add(name)
            elif not (params or {}).get("child"):
                self.ipsec_up.discard(name)
            return {"success": True, "log": []}
        if method == "ipsec_status":
            return {"charon": True, "loaded": sorted(self.ipsec), "sas": [
                {"name": n, "uniqueid": str(i + 1), "state": "ESTABLISHED", "local_host": "", "remote_host": "",
                 "initiator": True, "established": 0,
                 "children": [{"name": c["name"], "uniqueid": str(i + 1), "state": "INSTALLED", "bytes_in": 0,
                               "bytes_out": 0, "packets_in": 0, "packets_out": 0}
                              for c in self.ipsec[n].get("children", [])]}
                for i, n in enumerate(sorted(self.ipsec_up))]}
        if method == "ovpn_apply":
            import copy
            # a copy, as the daemon would hold it: the caller's dicts may change
            wanted = {i["id"]: copy.deepcopy(i) for i in (params or {}).get("instances", [])}
            was = {k: v.get("running") for k, v in self.ovpn.items()}
            reply = {"written": sorted(k for k in wanted if self.ovpn.get(k) != wanted[k]),
                     "started": sorted(k for k, i in wanted.items() if i.get("running") and not was.get(k)),
                     "restarted": [],
                     "stopped": sorted(k for k, i in wanted.items() if not i.get("running") and was.get(k)),
                     "removed": sorted(k for k in self.ovpn if k not in wanted), "errors": []}
            self.ovpn = wanted
            return reply
        if method == "ovpn_status":
            return {"instances": [{"id": k, "active": bool(i.get("running")), "connected": [],
                                   "state": "CONNECTED" if i.get("client") and i.get("running") else "",
                                   "bytes_in": 0, "bytes_out": 0} for k, i in self.ovpn.items()]}
        if method == "ovpn_auth_wait":
            if not self.ovpn_logins:
                await asyncio.sleep(min(float((params or {}).get("timeout_s") or 0), 1.0))
            waiting, self.ovpn_logins = self.ovpn_logins, []
            return {"requests": waiting}
        if method == "ovpn_auth_decide":
            self.ovpn_answers.append(dict(params or {}))
            return {"delivered": True}
        if method == "ovpn_kill":
            return {"killed": False}
        if method == "dns_apply":
            import copy
            spec = copy.deepcopy(params or {})
            old, self.dns = self.dns, spec
            changed = [] if old and {**old, "restart": False} == {**spec, "restart": False} else ["named.conf.local"]
            was = self.dns_up
            self.dns_up = bool(spec.get("running"))
            return {"changed": changed, "started": self.dns_up and not was, "stopped": was and not self.dns_up,
                    "reloaded": self.dns_up and was and bool(changed) and not spec.get("restart"),
                    "restarted": self.dns_up and was and bool(spec.get("restart"))}
        if method == "dns_check":
            return {"errors": []}
        if method == "dns_status":
            return {"active": self.dns_up, "state": "active" if self.dns_up else "inactive"}
        if method == "dhcp_apply":
            import copy
            spec = copy.deepcopy(params or {})
            old, self.dhcp = self.dhcp, spec
            changed = not (old and {**old, "restart": False} == {**spec, "restart": False})
            was = self.dhcp_up
            self.dhcp_up = bool(spec.get("running"))
            return {"changed": changed, "started": self.dhcp_up and not was, "stopped": was and not self.dhcp_up,
                    "reloaded": self.dhcp_up and was and changed and not spec.get("restart"),
                    "restarted": self.dhcp_up and was and bool(spec.get("restart"))}
        if method == "dhcp_render":
            return {"config": json.dumps({"Dhcp4": params or {}}, indent=2)}
        if method == "dhcp_status":
            return {"active": self.dhcp_up, "state": "active" if self.dhcp_up else "inactive"}
        if method == "dhcp_leases":
            return {"leases": []}
        if method == "proxy_apply":
            import copy
            spec = copy.deepcopy(params or {})
            old, self.proxy = self.proxy, spec
            changed = [] if old == spec else ["nginx.conf"]
            was = self.proxy_up
            self.proxy_up = bool(spec.get("running"))
            return {"changed": changed, "started": self.proxy_up and not was, "stopped": was and not self.proxy_up,
                    "reloaded": self.proxy_up and was and bool(changed), "without_certificate": []}
        if method == "proxy_check":
            return {"errors": []}
        if method == "host_query":
            out = self.host_output.get(params["what"])
            return {"installed": out is not None, "success": out is not None, "output": out or "", "error": ""}
        if method == "host_state":
            return {**self.host, "job": self.host["job"] if (params or {}).get("job") else None}
        if method == "host_task":
            self.host_tasks.append(dict(params))
            return {"changed": True, "unit": f"madmin-{params['action']}", "services": params.get("services") or [],
                    "reboot_at": None, "kernel_trial": None}
        if method == "proxy_certificate":
            host = params["host"]
            if params["change"] == "revoke":
                self.certificates.pop(host, None)
                return {"expires_at": None, "warning": None}
            if not params.get("domains"):
                raise MadmindError("invalid", "domains: from 1 to 100")
            self.certificates[host] = int(time.time()) + 90 * 86400
            self.not_renewed.discard(host)
            return {"expires_at": self.certificates[host], "warning": None}
        if method == "proxy_certificates":
            return {"certificates": [
                {"host": h, "expires_at": t, "renewed": h not in self.not_renewed}
                for h, t in sorted(self.certificates.items())]}
        if method == "proxy_preflight":
            return self.listeners
        if method == "proxy_status":
            return {"active": self.proxy_up, "state": "active" if self.proxy_up else "inactive"}
        if method == "firewall_status":
            return {"loaded": False, "managed": False, "applied_at": None, "repairs": 0, "last_error": None,
                    "pending_until": self.pending_until, "last_commit": self.last_commit}
        raise MadmindError("bad_request", f"unknown method {method}")


def _client_name() -> str:
    try:
        from config import MADMIN_VERSION
        return f"madmin {MADMIN_VERSION}"
    except Exception:
        return "madmin"


_client: Optional[MadmindClient] = None


def get_client() -> MadmindClient:
    global _client
    if _client is None:
        from config import get_settings
        mock = (os.environ.get("MOCK_MADMIND", "").lower() in ("1", "true", "yes")
                or get_settings().mock_iptables)
        path = os.environ.get("MADMIND_SOCKET", SOCKET_PATH)
        _client = MockMadmindClient(path) if mock else MadmindClient(path)
    return _client
