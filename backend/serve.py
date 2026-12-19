"""
How MADMIN listens (madmin.service runs `python serve.py`).

- /run/madmin/uvicorn.sock: the whole application. madmin-prepare makes the
  directory 2750 madmin:www-data before every start, so the socket takes the
  group www-data: only nginx, root and MADMIN itself reach it. No other local
  user can call the backend around nginx and choose its own X-Real-IP.
- 127.0.0.1:8000: /api/health only. The updater of a release before 2.38.0
  asks it there whether the update it is running went well.

Exactly one worker: login limits, audit queue, locks, background tasks and the
module routers mounted at runtime all live in this process.
"""
import os
import socket

SOCKET_PATH = os.environ.get("MADMIN_SOCKET", "/run/madmin/uvicorn.sock")
HEALTH_PATH = "/api/health"


class Listeners:
    """ASGI wrapper: on the socket the client and the scheme are the ones
    nginx states (a call without X-Real-IP, the installer's, has no client);
    over TCP only the health check is answered."""

    def __init__(self, app, port: int):
        self.app = app
        self.port = port

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        server = scope.get("server")
        if server and server[1] == self.port:
            if scope["type"] != "http" or scope["path"] != HEALTH_PATH:
                return await _refuse(scope, send)
        else:
            headers = dict(scope["headers"])
            ip = headers.get(b"x-real-ip", b"").decode("latin-1").strip()
            scope["client"] = (ip, 0) if ip else None
            proto = headers.get(b"x-forwarded-proto", b"").decode("latin-1").strip()
            if scope["type"] == "http" and proto in ("http", "https"):
                scope["scheme"] = proto
        await self.app(scope, receive, send)


async def _refuse(scope, send) -> None:
    if scope["type"] == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return
    await send({"type": "http.response.start", "status": 503, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b'{"detail":"MADMIN answers on its socket"}'})


def build():
    from core.firewall.protected_ports import BACKEND_PORT
    from main import app
    return Listeners(app, BACKEND_PORT)


def listen(path: str, port: int) -> list:
    """The listening sockets. The unix socket (the real service) is bound first
    and replaces a stale one. The 127.0.0.1:<port> health socket is only for a
    pre-2.38.0 updater, so its bind is best-effort: if a local process already
    holds the port, the backend must still start on its unix socket rather than
    crash-loop (which would leave a stale socket and strand panel traffic)."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix.bind(path)
    os.chmod(path, 0o660)
    sockets = [unix]
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        tcp.bind(("127.0.0.1", port))
        sockets.append(tcp)
    except OSError as e:
        import logging
        logging.getLogger("madmin.serve").warning(
            "legacy health port 127.0.0.1:%s not bound (%s); serving on the unix socket only", port, e)
        tcp.close()
    return sockets


def main() -> None:
    import uvicorn
    from core.firewall.protected_ports import BACKEND_PORT
    # The client comes from Listeners: uvicorn's own proxy headers would need
    # to trust every peer
    config = uvicorn.Config("serve:build", factory=True, proxy_headers=False)
    uvicorn.Server(config).run(sockets=listen(SOCKET_PATH, BACKEND_PORT))


if __name__ == "__main__":
    main()
