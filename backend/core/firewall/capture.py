"""
MADMIN traffic capture (tcpdump)

Live packet capture for troubleshooting from the panel. madmind runs one
tcpdump per capture (`capture_*`): its lines are read with a cursor and
streamed to the browser, the pcap can be downloaded for Wireshark once the
capture ends.

Bounded on every side: duration, packet count, pcap size, lines per second
sent to the browser (the rest is counted as dropped, the pcap keeps it all),
captures running at once. tcpdump is stopped when the stream ends (the browser
left), on an explicit stop, by the limits, at shutdown, and by madmind itself
when nobody reads the capture any more.

The streamed lines go back over HTTPS: capturing the management interface
would capture its own stream, so the panel's own connection is excluded by
default.
"""
import asyncio
import ipaddress
import logging
import os
import re
import shutil
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import AsyncIterator, Dict, List, Optional

from pydantic import BaseModel, field_validator

from config import get_settings
from core.concurrency import spawn_background
from core.madmind.client import MadmindError, MadmindUnavailable, get_client

logger = logging.getLogger(__name__)

DEFAULT_DURATION = 60
MAX_DURATION = 600
DEFAULT_PACKETS = 1000
MAX_PACKETS = 100_000
LINES_PER_SECOND = 200          # sent to the browser; the pcap keeps everything
MAX_RUNNING = 3                 # captures at once, one per user
PCAP_TTL = 1800                 # an ended capture's pcap stays downloadable this long
HEARTBEAT = 15                  # under nginx's proxy_read_timeout (300s)
BATCH_INTERVAL = 0.2

_IFACE_RE = re.compile(r"^[A-Za-z0-9._@-]{1,15}$")
# Free-form BPF (advanced): the expression grammar only, no quotes, no `;`,
# no backslash. tcpdump gets it as one argument after `--`, without a shell.
_BPF_RE = re.compile(r"^[A-Za-z0-9 .:/()!&|<>=\[\]-]{1,500}$")
PROTOCOLS = ("tcp", "udp", "icmp", "arp")


class CaptureError(Exception):
    """A capture that cannot start (bad filter, too many running)."""


class CaptureBusy(CaptureError):
    pass


def list_interfaces(include_loopback: bool = False) -> List[str]:
    """
    Every interface the kernel has (VPN tunnels included), plus "any".

    Loopback only with include_loopback (superusers): it carries the
    plaintext nginx -> backend hop, i.e. every other user's bearer token
    and login form.
    """
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        names = []
    return ["any"] + [n for n in names if _IFACE_RE.match(n)
                      and (include_loopback or n != "lo")]


class CaptureSpec(BaseModel):
    interface: str = "any"
    protocol: Optional[str] = None
    host: Optional[str] = None
    src: Optional[str] = None
    dst: Optional[str] = None
    net: Optional[str] = None
    port: Optional[int] = None
    bpf: Optional[str] = None
    duration: int = DEFAULT_DURATION
    max_packets: int = DEFAULT_PACKETS
    snaplen: int = 0                # 0 = whole packet
    link_level: bool = False        # -e: MAC addresses
    verbose: bool = False           # -v
    exclude_panel: bool = True

    @field_validator("interface")
    @classmethod
    def _iface(cls, v):
        if v != "any" and not _IFACE_RE.match(v or ""):
            raise ValueError("Interfaccia non valida")
        return v

    @field_validator("protocol")
    @classmethod
    def _proto(cls, v):
        if v in (None, ""):
            return None
        if v not in PROTOCOLS:
            raise ValueError("Protocollo non valido")
        return v

    @field_validator("host", "src", "dst")
    @classmethod
    def _ip(cls, v):
        if v in (None, ""):
            return None
        try:
            return str(ipaddress.IPv4Address(v.strip()))
        except ValueError:
            raise ValueError(f"Indirizzo IPv4 non valido: {v}")

    @field_validator("net")
    @classmethod
    def _net(cls, v):
        if v in (None, ""):
            return None
        try:
            return str(ipaddress.IPv4Network(v.strip(), strict=False))
        except ValueError:
            raise ValueError(f"Rete non valida: {v}")

    @field_validator("port")
    @classmethod
    def _port(cls, v):
        if v is not None and not 1 <= v <= 65535:
            raise ValueError("Porta non valida")
        return v

    @field_validator("bpf")
    @classmethod
    def _bpf(cls, v):
        if v is None or not v.strip():
            return None
        v = " ".join(v.split())
        if not _BPF_RE.match(v):
            raise ValueError("Il filtro contiene caratteri non ammessi")
        return v

    @field_validator("duration")
    @classmethod
    def _duration(cls, v):
        if not 1 <= v <= MAX_DURATION:
            raise ValueError(f"Durata tra 1 e {MAX_DURATION} secondi")
        return v

    @field_validator("max_packets")
    @classmethod
    def _packets(cls, v):
        if not 1 <= v <= MAX_PACKETS:
            raise ValueError(f"Pacchetti tra 1 e {MAX_PACKETS}")
        return v

    @field_validator("snaplen")
    @classmethod
    def _snaplen(cls, v):
        if v != 0 and not 64 <= v <= 262144:
            raise ValueError("Snaplen: 0 (intero pacchetto) oppure tra 64 e 262144")
        return v


def build_filter(spec: CaptureSpec, panel_port: Optional[int], client_ip: Optional[str],
                 exclude_loopback: bool = True) -> str:
    """
    The BPF expression for a capture ("" = everything).

    exclude_loopback drops host-internal traffic whatever the user filter
    says: on "any" it would otherwise include the plaintext nginx -> backend
    hop (127.0.0.1:8000) and the PostgreSQL connection.
    """
    if spec.port is not None and spec.protocol in ("icmp", "arp"):
        raise CaptureError("La porta non si applica a ICMP o ARP")
    parts: List[str] = []
    if spec.protocol:
        parts.append(spec.protocol)
    if spec.host:
        parts.append(f"host {spec.host}")
    if spec.src:
        parts.append(f"src host {spec.src}")
    if spec.dst:
        parts.append(f"dst host {spec.dst}")
    if spec.net:
        parts.append(f"net {spec.net}")
    if spec.port is not None:
        parts.append(f"port {spec.port}")
    if spec.bpf:
        parts.append(f"({spec.bpf})")
    if spec.exclude_panel and panel_port and client_ip:
        try:
            ipaddress.IPv4Address(client_ip)
            parts.append(f"not (tcp port {int(panel_port)} and host {client_ip})")
        except ValueError:
            pass
    if exclude_loopback:
        parts.append("not (src net 127.0.0.0/8 and dst net 127.0.0.0/8)")
        parts.append("not (ip6 and src host ::1 and dst host ::1)")
    return " and ".join(parts)


async def validate_filter(interface: str, expr: str) -> None:
    """Compile the expression with tcpdump -d (nothing captured); CaptureError with its message."""
    if not expr:
        return
    try:
        await get_client().call("capture_check", {"interface": interface, "filter": expr}, timeout=20.0)
    except MadmindError as e:
        raise CaptureError(_message(e))


def _message(e: MadmindError) -> str:
    return e.message if isinstance(e, MadmindUnavailable) else f"tcpdump: {e.message}"


@dataclass
class CaptureSession:
    id: str
    owner_id: str
    owner: str
    interface: str
    expr: str
    spec: CaptureSpec
    started: float = field(default_factory=time.monotonic)
    started_at: float = field(default_factory=time.time)
    remote: int = 0                 # madmind's id of it
    running: bool = True
    stop_reason: Optional[str] = None
    end_reason: Optional[str] = None
    ended_at: Optional[float] = None
    packets: int = 0
    dropped: int = 0
    bytes: int = 0                  # of the pcap
    error: Optional[str] = None

    def has_pcap(self) -> bool:
        # 24 bytes = the pcap header alone (no packet)
        return self.bytes > 24


_sessions: Dict[str, CaptureSession] = {}
_start_lock = asyncio.Lock()


def get_session(capture_id: str) -> Optional[CaptureSession]:
    return _sessions.get(capture_id)


async def start(spec: CaptureSpec, expr: str, owner_id: str, owner: str) -> CaptureSession:
    """Start tcpdump; a running capture of the same user is stopped first."""
    async with _start_lock:
        await cleanup_expired()
        for sess in list(_sessions.values()):
            if sess.running and sess.owner_id == owner_id:
                await stop(sess, "replaced")
        if sum(1 for s in _sessions.values() if s.running) >= MAX_RUNNING:
            raise CaptureBusy(f"Già {MAX_RUNNING} catture in corso: riprovare più tardi")

        request = {"interface": spec.interface, "filter": expr, "duration": spec.duration,
                   "packets": spec.max_packets, "snaplen": spec.snaplen,
                   "link_level": spec.link_level, "verbose": spec.verbose}
        try:
            remote = (await get_client().call("capture_start", request, timeout=20.0))["id"]
        except MadmindError as e:
            raise CaptureError(_message(e))
        sess = CaptureSession(id=uuid.uuid4().hex, owner_id=owner_id, owner=owner,
                              interface=spec.interface, expr=expr, spec=spec, remote=remote)
        _sessions[sess.id] = sess
        logger.info(f"Capture {sess.id} started by {owner} on {spec.interface}: {expr or '(all)'}")
        return sess


async def stop(sess: CaptureSession, reason: str) -> None:
    """Ask the capture to stop: tcpdump writes its pcap out and leaves."""
    if not sess.running:
        return
    sess.stop_reason = sess.stop_reason or reason
    await _stop_remote(sess)


async def _stop_remote(sess: CaptureSession) -> None:
    try:
        await get_client().call("capture_stop", {"id": sess.remote}, timeout=20.0)
    except MadmindError as e:
        # madmind stops by itself a capture that nobody reads
        logger.warning(f"Capture {sess.id} not stopped: {e}")


def _finish(sess: CaptureSession, reason: str) -> None:
    sess.running = False
    sess.end_reason = reason
    sess.ended_at = time.time()
    logger.info(f"Capture {sess.id} ended ({reason}): {sess.packets} packets, {sess.dropped} not shown")


async def events(sess: CaptureSession) -> AsyncIterator[dict]:
    """
    The capture as stream events: start, pkt (line batches), stats, hb, end.
    When the browser leaves the generator is cancelled: tcpdump is stopped
    by a task of its own, nothing can be awaited here any more.
    """
    reason = None
    try:
        yield {"t": "start", "id": sess.id, "interface": sess.interface, "filter": sess.expr,
               "duration": sess.spec.duration, "max_packets": sess.spec.max_packets}
        async for ev in _read_events(sess):
            if ev["t"] == "_reason":
                reason = ev["reason"]
            else:
                yield ev
    finally:
        if reason is None:
            spawn_background(_stop_remote(sess), "capture-stop")
        _finish(sess, reason or sess.stop_reason or "client")
    yield {"t": "end", "reason": reason, "packets": sess.packets, "dropped": sess.dropped,
           "pcap": sess.has_pcap(), "error": sess.error}


async def _read_events(sess: CaptureSession) -> AsyncIterator[dict]:
    after = 0
    last_stats = last_sent = time.monotonic()
    window, shown = int(time.monotonic()), 0

    while True:
        try:
            got = await get_client().call("capture_read", {"id": sess.remote, "after": after})
        except MadmindError as e:
            sess.error = _message(e)
            yield {"t": "_reason", "reason": "error"}
            return
        now = time.monotonic()
        after = got["next"]
        sess.packets, sess.bytes = got["packets"], got["bytes"]
        if int(now) != window:
            window, shown = int(now), 0
        batch = got["lines"][:LINES_PER_SECOND - shown]
        shown += len(batch)
        # a packet is one line plus, with -v, some that start with a blank
        sess.dropped += got["lost"] + sum(1 for l in got["lines"][len(batch):] if l and not l[0].isspace())
        if batch:
            yield {"t": "pkt", "lines": batch}
            last_sent = now
        end = got.get("end")
        if end or now - last_stats >= 1:
            yield {"t": "stats", "packets": sess.packets, "dropped": sess.dropped, "bytes": sess.bytes,
                   "elapsed": round(now - sess.started)}
            last_stats = last_sent = now
        if end:
            if got.get("error"):
                sess.error = f"tcpdump: {got['error']}"
            yield {"t": "_reason", "reason": sess.stop_reason or end}
            return
        if now - last_sent >= HEARTBEAT:
            yield {"t": "hb"}
            last_sent = now
        # a full answer: more is waiting
        if len(got["lines"]) < 1000:
            await asyncio.sleep(BATCH_INTERVAL)


async def pcap(sess: CaptureSession) -> AsyncIterator[bytes]:
    """The pcap of an ended capture, in pieces."""
    import base64
    offset = 0
    while True:
        got = await get_client().call("capture_fetch", {"id": sess.remote, "offset": offset}, timeout=20.0)
        piece = base64.b64decode(got["data"])
        if not piece:
            return
        yield piece
        offset += len(piece)


async def cleanup_expired() -> None:
    """Forget ended captures older than PCAP_TTL and remove their pcap."""
    now = time.time()
    for sid, sess in list(_sessions.items()):
        if not sess.running and sess.ended_at and now - sess.ended_at > PCAP_TTL:
            _sessions.pop(sid, None)
            try:
                await get_client().call("capture_delete", {"id": sess.remote}, timeout=20.0)
            except MadmindError:
                pass    # madmind forgets it too


def purge_dir() -> None:
    """At startup: the pcaps of a version before 2.34.0, kept in the data directory."""
    shutil.rmtree(Path(get_settings().data_dir) / "captures", ignore_errors=True)


async def stop_all() -> None:
    """At shutdown."""
    for sess in list(_sessions.values()):
        if sess.running:
            await stop(sess, "shutdown")
