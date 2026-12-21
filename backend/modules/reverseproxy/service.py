"""
Reverse Proxy Module - Service Layer

The checks of the API's values, the port preflight, the conflict sentinel and
the log viewer of the dedicated nginx instance (nginx-revproxy.service,
separate from the dashboard nginx). Its configuration, unit, certificates
and what else holds ports 80 and 443 are madmind's (sync.py): the backend
runs no command and writes no system file.
"""
import os
import re
import gzip
import unicodedata
import logging
import ipaddress
from pathlib import Path
from collections import deque
from datetime import datetime
from typing import List, Optional, Tuple, Dict, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_settings

from . import sync

logger = logging.getLogger(__name__)

SERVICE_NAME = "nginx-revproxy"
NGINX_LOG_DIR = Path("/var/log/nginx-revproxy")
PROXY_FILE_PREFIX = "madmin-proxy-"
# Where versions before 2.35.0 noted a port conflict (madmind removes it when
# it sets the instance up)
_OLD_SENTINEL = Path("/etc/madmin/reverseproxy/.disabled-due-to-conflict")

# The directives a host's custom configuration may contain (2.41.0): an
# allowlist, identical to madmind-api revproxy.rs ALLOWED. Anything else is
# refused, so a directive nginx (or a module loaded from modules-enabled)
# adds later is refused too: files opened by the root master (logs, temp
# paths, certificates), code (njs, perl, lua), upstreams, access control
# (allow/deny, auth_*, satisfy), the server's root.
NGINX_ALLOWED_DIRECTIVES = frozenset({
    # headers to the client and to the upstream
    "add_header", "proxy_set_header", "proxy_hide_header", "proxy_pass_header", "proxy_ignore_headers",
    # the proxied connection
    "proxy_http_version", "proxy_buffering", "proxy_buffer_size", "proxy_buffers", "proxy_busy_buffers_size",
    "proxy_request_buffering", "proxy_max_temp_file_size", "proxy_read_timeout", "proxy_send_timeout",
    "proxy_connect_timeout", "proxy_cookie_path", "proxy_cookie_domain", "proxy_cookie_flags",
    "proxy_ssl_server_name", "proxy_ssl_name", "proxy_cache_bypass", "proxy_no_cache",
    # requests and responses
    "client_max_body_size", "client_body_buffer_size", "client_body_timeout", "client_header_timeout",
    "large_client_header_buffers", "keepalive_timeout", "send_timeout", "limit_rate", "limit_rate_after",
    "chunked_transfer_encoding", "underscores_in_headers", "ignore_invalid_headers", "merge_slashes",
    "server_tokens", "charset", "default_type", "expires", "etag", "if_modified_since",
    "absolute_redirect", "port_in_redirect", "server_name_in_redirect",
    "gzip", "gzip_types", "gzip_min_length", "gzip_comp_level", "gzip_proxied", "gzip_vary",
    "sub_filter", "sub_filter_once", "sub_filter_types", "sub_filter_last_modified",
    # blocks and internal rewriting (rewrite / error_page: internal targets only)
    "location", "if", "set", "rewrite", "error_page", "internal",
})
# The directives that open a block
NGINX_BLOCK_DIRECTIVES = frozenset({"location", "if"})
_NGINX_NAME_RE = re.compile(r'[a-zA-Z_][a-zA-Z0-9_]*')
# The characters nginx separates words with
NGINX_SPACE = " \t\r\n"
# Longest custom configuration of a host, in bytes (madmind-api revproxy MAX_CUSTOM)
MAX_CUSTOM_CONFIG = 65536


def _nginx_tokens(snippet: str):
    """Tokenize like nginx's ngx_conf_read_token: yields (kind, value) with kind
    'word' or one of ';', '{', '}'. A '#' starts a comment only at the start of a
    word and never inside quotes; quotes open a word only at its start; a
    backslash escapes the next character. Raises ValueError on an open quote."""
    i, n = 0, len(snippet)
    while i < n:
        c = snippet[i]
        if c in NGINX_SPACE:
            i += 1
        elif c == '#':
            while i < n and snippet[i] != '\n':
                i += 1
        elif c in ';{}':
            yield c, c
            i += 1
        elif c in '"\'':
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise ValueError("Virgolette non chiuse nella configurazione nginx")
                if snippet[j] == '\\' and j + 1 < n:
                    buf.append(snippet[j + 1]); j += 2; continue
                if snippet[j] == c:
                    break
                buf.append(snippet[j]); j += 1
            yield 'word', ''.join(buf)
            i = j + 1
        else:
            j, buf = i, []
            while j < n and snippet[j] not in NGINX_SPACE and snippet[j] not in ';{}':
                if snippet[j] == '\\' and j + 1 < n:
                    buf.append(snippet[j + 1]); j += 2; continue
                buf.append(snippet[j]); j += 1
            yield 'word', ''.join(buf)
            i = j


def _internal_target(target: str) -> bool:
    """A URI nginx serves itself: a path or a named location, never a URL or
    a variable (both can send the client elsewhere)."""
    return target.startswith(("/", "@")) and "://" not in target


def _check_nginx_args(name: str, args: list) -> None:
    """rewrite and error_page only to internal targets."""
    if name == "rewrite" and not (len(args) >= 2 and args[1].startswith("/") and "://" not in args[1]):
        raise ValueError("rewrite: la destinazione deve essere un percorso di questo host (/...)")
    if name == "error_page" and not (len(args) >= 2 and _internal_target(args[-1])):
        raise ValueError("error_page: la destinazione deve essere un percorso (/...) o una location (@...)")


def validate_custom_nginx_config(snippet: str) -> None:
    """Raise ValueError unless snippet is a balanced list of allowed directives.

    The snippet is placed inside the host's server block: braces must balance and
    never close it, every directive name must be a plain word in the allowlist
    (also nested; a quoted or escaped name is refused), only location and if
    open blocks, rewrite and error_page only lead inside the host."""
    if not snippet:
        return
    if len(snippet.encode()) > MAX_CUSTOM_CONFIG:
        raise ValueError("Configurazione nginx personalizzata troppo lunga")
    # Whitespace nginx does not split on and control characters would make
    # nginx read other words than this check (madmind refuses them as well)
    for c in snippet:
        if c not in NGINX_SPACE and (c.isspace() or unicodedata.category(c) == "Cc"):
            raise ValueError(f"Carattere U+{ord(c):04X} non ammesso nella configurazione nginx")
    depth = 0
    expect_name = True
    name, args = "", []
    for kind, value in _nginx_tokens(snippet):
        if kind == '{':
            if expect_name:
                raise ValueError("Blocco senza direttiva nella configurazione nginx")
            if name not in NGINX_BLOCK_DIRECTIVES:
                raise ValueError(f"La direttiva '{name}' non apre un blocco")
            depth += 1
            expect_name = True
        elif kind == '}':
            if not expect_name:
                raise ValueError("Direttiva non terminata da ';' prima di '}'")
            depth -= 1
            if depth < 0:
                raise ValueError("'}' in eccesso: la configurazione non può chiudere il blocco server")
        elif kind == ';':
            if expect_name:
                continue
            if name in NGINX_BLOCK_DIRECTIVES:
                raise ValueError(f"La direttiva '{name}' vuole un blocco {{ }}")
            _check_nginx_args(name, args)
            expect_name = True
        elif expect_name:
            expect_name = False
            if not _NGINX_NAME_RE.fullmatch(value):
                raise ValueError(f"Nome di direttiva non valido: {value[:40]!r}")
            name, args = value.lower(), []
            if name not in NGINX_ALLOWED_DIRECTIVES:
                raise ValueError(f"Direttiva '{value}' non ammessa nella configurazione personalizzata")
        else:
            args.append(value)
    if depth != 0:
        raise ValueError("Parentesi graffe non bilanciate nella configurazione nginx")
    if not expect_name:
        raise ValueError("Ultima direttiva non terminata da ';'")


def safe_custom_nginx_config(snippet: Optional[str], host_name: str = "") -> str:
    """The snippet if it passes validation, else "" (rows restored from an archive
    or written before the validator existed are checked again at render time)."""
    try:
        validate_custom_nginx_config(snippet or "")
        return snippet or ""
    except ValueError as e:
        logger.warning(f"Custom nginx config of host {host_name!r} dropped: {e}")
        return ""


# ============================================================================
# Sentinel (conflict marker)
# ============================================================================

def _sentinel() -> Path:
    return Path(get_settings().data_dir) / "reverseproxy" / "blocked"


def is_blocked() -> Tuple[bool, str]:
    """Return (True, reason) if the module is blocked by a port conflict."""
    for f in (_sentinel(), _OLD_SENTINEL):
        try:
            return True, f.read_text().strip()
        except FileNotFoundError:
            continue
        except OSError:
            return True, "Conflitto porte 80/443 (dettagli non leggibili)"
    return False, ""


def write_sentinel(reason: str) -> None:
    f = _sentinel()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(reason)


def clear_sentinel() -> None:
    _sentinel().unlink(missing_ok=True)


# ============================================================================
# Preflight (port conflict check)
# ============================================================================

def _port_in_spec(port_spec: str, target: int) -> bool:
    """True if `target` is in port_spec like '80', '80,443', '80:90'."""
    if not port_spec:
        return False
    for chunk in str(port_spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" in chunk:
            try:
                lo, hi = chunk.split(":", 1)
                if int(lo) <= target <= int(hi):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(chunk) == target:
                    return True
            except ValueError:
                continue
    return False


async def _check_dnat_conflicts(session: AsyncSession) -> List[str]:
    """DB DNAT rules on 80/443 that would collide with the module."""
    from core.firewall.models import MachineFirewallRule

    conflicts: List[str] = []
    result = await session.execute(
        select(MachineFirewallRule).where(
            MachineFirewallRule.enabled == True,  # noqa: E712
            MachineFirewallRule.chain == "PREROUTING",
            MachineFirewallRule.action == "DNAT",
        )
    )
    for rule in result.scalars().all():
        for p in (80, 443):
            if _port_in_spec(rule.port or "", p):
                conflicts.append(
                    f"Regola firewall DNAT (id {rule.id}) usa la porta {p} "
                    f"in PREROUTING → {rule.to_destination or '?'}"
                )
                break
    return conflicts


async def preflight_check(session: AsyncSession) -> Dict[str, Any]:
    """Return {ok, conflicts:[{type,detail}], warnings:[...]}: the panel's
    nginx and DNAT rules on 80/443 are conflicts, other processes listening
    there a warning."""
    conflicts = [{"type": "firewall_dnat", "detail": d} for d in await _check_dnat_conflicts(session)]
    try:
        found = await sync.listeners()
    except sync.ProxySyncError as e:
        found = {}
        warnings = [{"type": "madmind", "detail": f"Porte 80/443 non controllate: {e}"}]
    else:
        warnings = [{"type": "process_listen",
                     "detail": f"Processo in ascolto su porta {p['port']}: {p['by'] or '?'}"}
                    for p in found.get("processes", [])]
    conflicts += [{"type": "nginx_listen",
                   "detail": f"nginx ascolta su porta {n['port']} in '{n['by']}' (vhost non gestito dal modulo)"}
                  for n in found.get("nginx", [])]
    return {"ok": not conflicts, "conflicts": conflicts, "warnings": warnings}


def hash_password(plain: str) -> str:
    """
    bcrypt hash for nginx auth_basic ($2b$, accepted by libxcrypt). Computed
    here rather than with `htpasswd -nbB x <password>`, which put the password
    on the command line, visible in the process list.
    """
    import bcrypt
    from core.auth.service import bcrypt_input
    return bcrypt.hashpw(bcrypt_input(plain), bcrypt.gensalt()).decode()


# ============================================================================
# Logs (per-host files + nginx global logs, including logrotate archives)
# ============================================================================

LOG_TYPES = ("access", "error")
GLOBAL_LOG_SOURCE = "global"
MAX_LOG_LINES = 2000
_TAIL_BLOCK = 64 * 1024

# nginx `combined` format
_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
_ERROR_RE = re.compile(
    r'^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] '
    r'\d+#\d+: (?:\*\d+ )?(?P<message>.*)$'
)
_ERROR_CLIENT_RE = re.compile(r'client: ([^,]+)')
_ERROR_HOST_RE = re.compile(r'host: "([^"]*)"')


def host_log_path(host_id, kind: str) -> Path:
    return NGINX_LOG_DIR / f"{PROXY_FILE_PREFIX}{host_id}.{kind}.log"


def log_base_path(source: str, kind: str) -> Path:
    """Current log file for a source ("global" or a host UUID, already validated)."""
    if source == GLOBAL_LOG_SOURCE:
        return NGINX_LOG_DIR / f"{kind}.log"
    return host_log_path(source, kind)


def _rotated_path(base: Path, index: int) -> Optional[Path]:
    """logrotate naming: base, base.1, base.2.gz, ... (delaycompress)."""
    if index == 0:
        return base
    for candidate in (Path(f"{base}.{index}"), Path(f"{base}.{index}.gz")):
        if candidate.exists():
            return candidate
    return None


def list_log_files(base: Path) -> List[Dict[str, Any]]:
    """Current file plus every rotated archive, newest first."""
    pattern = re.compile(rf"^{re.escape(base.name)}(?:\.(\d+)(\.gz)?)?$")
    files = []
    if base.parent.exists():
        for f in base.parent.iterdir():
            m = pattern.match(f.name)
            if not m or not f.is_file():
                continue
            st = f.stat()
            files.append({
                "index": int(m.group(1) or 0),
                "name": f.name,
                "compressed": bool(m.group(2)),
                "size": st.st_size,
                "modified": datetime.fromtimestamp(st.st_mtime),
            })
    return sorted(files, key=lambda x: x["index"])


def _parse_access_line(line: str) -> Dict[str, Any]:
    m = _ACCESS_RE.match(line)
    if not m:
        return {"raw": line}
    parts = m.group("request").split(" ", 2)
    method, path, protocol = parts if len(parts) == 3 else ("", m.group("request"), "")
    try:
        time = datetime.strptime(m.group("time"), "%d/%b/%Y:%H:%M:%S %z").strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        time = m.group("time")
    return {
        "raw": line,
        "time": time,
        "ip": m.group("ip"),
        "user": None if m.group("user") == "-" else m.group("user"),
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(m.group("status")),
        "bytes": 0 if m.group("bytes") == "-" else int(m.group("bytes")),
        "referer": None if m.group("referer") in (None, "-") else m.group("referer"),
        "agent": m.group("agent"),
    }


def _parse_error_line(line: str) -> Dict[str, Any]:
    m = _ERROR_RE.match(line)
    if not m:
        return {"raw": line}
    message = m.group("message")
    client = _ERROR_CLIENT_RE.search(message)
    host = _ERROR_HOST_RE.search(message)
    return {
        "raw": line,
        "time": m.group("time").replace("/", "-"),
        "level": m.group("level"),
        "message": message,
        "client": client.group(1) if client else None,
        "host": host.group(1) if host else None,
    }


def _tail_lines(path: Path, count: int) -> List[str]:
    """Last `count` lines of an uncompressed file without reading all of it."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        data = b""
        while pos > 0 and data.count(b"\n") <= count:
            step = min(_TAIL_BLOCK, pos)
            pos -= step
            f.seek(pos)
            data = f.read(step) + data
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[-count:]


def read_log(
    base: Path,
    kind: str,
    index: int = 0,
    lines: int = 500,
    search: str = "",
    status_class: Optional[int] = None,
) -> Dict[str, Any]:
    """Return the last `lines` matching entries of a log file, newest first.

    Filters (`search`, case-insensitive substring; `status_class`, 2..5 for
    access logs) are applied before the limit, so a filtered read scans the
    whole file. Blocking: call from a worker thread.
    """
    path = _rotated_path(base, index)
    if path is None or not path.exists():
        return {"file": None, "exists": False, "entries": [], "truncated": False}

    parse = _parse_access_line if kind == "access" else _parse_error_line
    needle = search.lower()
    filtered = bool(needle) or status_class is not None
    compressed = path.suffix == ".gz"

    if not filtered and not compressed:
        raw = _tail_lines(path, lines + 1)
        truncated = len(raw) > lines
        entries = [parse(l) for l in raw[-lines:] if l]
    else:
        window: deque = deque(maxlen=lines)
        matched = 0
        opener = gzip.open if compressed else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or (needle and needle not in line.lower()):
                    continue
                entry = parse(line)
                if status_class is not None and entry.get("status", 0) // 100 != status_class:
                    continue
                window.append(entry)
                matched += 1
        entries = list(window)
        truncated = matched > lines

    entries.reverse()
    return {"file": path.name, "exists": True, "entries": entries, "truncated": truncated}


# ============================================================================
# Validation helpers
# ============================================================================

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)


def normalize_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    return d


def is_valid_domain(domain: str) -> bool:
    d = normalize_domain(domain)
    return bool(DOMAIN_RE.match(d))


def is_valid_subject(subject: str) -> bool:
    try:
        ipaddress.ip_network(subject, strict=False)
        return True
    except ValueError:
        return False


def is_valid_forward_host(host: str) -> bool:
    h = (host or "").strip()
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    return bool(re.match(r"^[a-zA-Z0-9._-]+$", h)) and len(h) <= 253
