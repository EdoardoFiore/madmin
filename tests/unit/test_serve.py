"""How the backend listens (serve.py): the client nginx states, the health
check alone over TCP, the socket's mode."""
import asyncio
import os
import socket
import stat

import serve


def call(server, path="/api/health", headers=(), kind="http"):
    """(scope the application got or None, messages sent)."""
    seen, sent = [], []

    async def app(scope, receive, send):
        seen.append(scope)

    async def send(message):
        sent.append(message)

    scope = {"type": kind, "server": server, "client": ("198.51.100.9", 5) if server[1] else None, "path": path,
             "scheme": "http", "headers": list(headers)}
    asyncio.run(serve.Listeners(app, 8000)(scope, None, send))
    return (seen[0] if seen else None), sent


def test_client_and_scheme_from_nginx():
    scope, _ = call(("/run/x.sock", None), headers=[(b"x-real-ip", b"192.0.2.7"), (b"x-forwarded-proto", b"https"),
                                                    (b"x-forwarded-for", b"10.0.0.1, 192.0.2.7")])
    assert scope["client"] == ("192.0.2.7", 0) and scope["scheme"] == "https"
    # The installer, straight on the socket
    scope, _ = call(("/run/x.sock", None), path="/api/auth/init", headers=[(b"x-forwarded-proto", b"gopher")])
    assert scope["client"] is None and scope["scheme"] == "http"


def test_tcp_answers_health_only():
    tcp = ("127.0.0.1", 8000)
    scope, sent = call(tcp, headers=[(b"x-real-ip", b"192.0.2.7")])
    assert scope["client"] == ("198.51.100.9", 5) and not sent
    for path in ("/api/auth/init", "/api/health/", "/", "/api/auth/token"):
        scope, sent = call(tcp, path=path)
        assert scope is None and sent[0]["status"] == 503, path
    scope, sent = call(tcp, kind="websocket")
    assert scope is None and sent[0]["type"] == "websocket.close"


def test_listen_replaces_a_stale_socket(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # a unix socket's path is short
    for _ in range(2):
        socks = serve.listen("s.sock", 0)
        assert [s.family for s in socks] == [socket.AF_UNIX, socket.AF_INET]
        assert stat.S_IMODE(os.stat("s.sock").st_mode) == 0o660
        for s in socks:
            s.close()
