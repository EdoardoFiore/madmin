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


class MockMadmindClient(MadmindClient):
    """The daemon's replies, in process (MOCK_MADMIND=true)."""

    async def call(self, method: str, params: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        if method == "hello":
            return {"daemon": "mock", "protocol": PROTOCOL_VERSION}
        if method == "health":
            return {"status": "ok", "uptime_s": 0, "pid": os.getpid()}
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
        if method == "firewall_apply":
            ruleset = params or {}
            chains = ruleset.get("chains", [])
            sets = ruleset.get("sets", [])
            return {"changed": True, "chains": len(chains), "rules": sum(len(c.get("rules", [])) for c in chains),
                    "sets": len(sets), "elements": sum(len(s.get("elements", [])) for s in sets)}
        if method == "firewall_clear":
            return {"removed": False}
        if method == "firewall_counters":
            return {"rules": []}
        if method == "firewall_status":
            return {"loaded": False, "managed": False, "applied_at": None, "repairs": 0, "last_error": None}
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
