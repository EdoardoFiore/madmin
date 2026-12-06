"""Python side of madmind's protocol, against a fake daemon on a temp socket."""
import asyncio
import json
import os
import tempfile

import pytest

from core.madmind.client import MadmindClient, MadmindError, MadmindUnavailable, MockMadmindClient


async def fake_daemon(path, handler):
    async def serve(reader, writer):
        while line := await reader.readline():
            req = json.loads(line)
            reply = handler(req)
            if reply is None:
                break
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        writer.close()
    return await asyncio.start_unix_server(serve, path)


def standard(req):
    if req["method"] == "hello":
        assert req["params"]["protocol"] == 1
        return {"id": req["id"], "result": {"daemon": "0.1.0", "protocol": 1}}
    if req["method"] == "health":
        return {"id": req["id"], "result": {"status": "ok", "uptime_s": 3, "pid": 1}}
    return {"id": req["id"], "error": {"code": "bad_request", "message": "unknown"}}


@pytest.fixture
def sock():
    d = tempfile.mkdtemp()
    yield os.path.join(d, "m.sock")


async def test_hello_then_call(sock):
    server = await fake_daemon(sock, standard)
    async with server:
        assert (await MadmindClient(sock).health())["status"] == "ok"


async def test_error_reply_raises(sock):
    server = await fake_daemon(sock, standard)
    async with server:
        with pytest.raises(MadmindError) as e:
            await MadmindClient(sock).call("nope")
        assert e.value.code == "bad_request"


async def test_mismatched_id_refused(sock):
    def wrong_id(req):
        return {"id": req["id"] + 100, "result": {}}
    server = await fake_daemon(sock, wrong_id)
    async with server:
        with pytest.raises(MadmindError) as e:
            await MadmindClient(sock).health()
        assert e.value.code == "bad_reply"


async def test_closed_connection_is_unavailable(sock):
    server = await fake_daemon(sock, lambda req: None)
    async with server:
        with pytest.raises(MadmindUnavailable):
            await MadmindClient(sock).health()


async def test_missing_socket_is_unavailable(sock):
    with pytest.raises(MadmindUnavailable):
        await MadmindClient(sock).health()


async def test_timeout_is_unavailable(sock):
    async def silent(reader, writer):
        await asyncio.sleep(5)
    server = await asyncio.start_unix_server(silent, sock)
    async with server:
        with pytest.raises(MadmindUnavailable):
            await MadmindClient(sock, timeout=0.3).health()


async def test_mock():
    assert (await MockMadmindClient().health())["status"] == "ok"
