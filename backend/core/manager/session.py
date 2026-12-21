"""
Session channel: WSS <manager>/agent/session, same client certificate as the
reports, opened only when the answer to a report asks for it (open_session).

It carries what must happen now and cannot wait for the next report:
commands whose caller is waiting (support access) and tunnel.open. Their
progress and results go back on the session, never in the reports. There is
no reconnection here: when the session ends (the manager closes it once
nothing needs it, or the network drops it), the next answer that asks for it
opens a new one.

Frames this agent does not know, and malformed ones, are ignored.
"""
import asyncio
import logging
from typing import Optional
from urllib.parse import urlsplit

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from config import MADMIN_VERSION
from core.concurrency import spawn_background

from . import protocol

logger = logging.getLogger("madmin.manager")

_OPEN_TIMEOUT = 15


class Session:
    def __init__(self, agent) -> None:
        self._agent = agent
        self._task: Optional[asyncio.Task] = None

    @property
    def active(self) -> bool:
        return self._task is not None and not self._task.done()

    def open(self, identity) -> None:
        if not self.active:
            self._task = spawn_background(self._run(identity), "manager-session")

    async def close(self) -> None:
        task, self._task = self._task, None
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _run(self, identity) -> None:
        manager_host = urlsplit(identity.manager_url).hostname or ""
        try:
            ssl_ctx = await asyncio.to_thread(identity.ssl_context)
            async with connect(
                identity.wss_url("/agent/session"),
                ssl=ssl_ctx,
                open_timeout=_OPEN_TIMEOUT,
                ping_interval=20,
                ping_timeout=20,
                close_timeout=5,
                max_size=protocol.MAX_FRAME,
                user_agent_header=f"madmin-agent/{MADMIN_VERSION}",
            ) as ws:
                logger.info("Manager: session open")
                outbox: asyncio.Queue = asyncio.Queue(maxsize=1000)

                def reply(text: str) -> None:
                    try:
                        outbox.put_nowait(text)
                    except asyncio.QueueFull:
                        logger.warning("Manager: session outbox full, frame dropped")

                async def writer() -> None:
                    while True:
                        await ws.send(await outbox.get())

                sender = asyncio.create_task(writer())
                try:
                    async for raw in ws:
                        try:
                            msg = protocol.parse(raw)
                        except protocol.ProtocolError as e:
                            logger.warning("Manager: bad frame on the session ignored (%s)", e)
                            continue
                        if msg["type"] == protocol.CMD:
                            self._agent.dispatch(msg["id"], msg["payload"], manager_host, reply)
                        else:
                            # A newer manager may send frames this agent does not know
                            logger.debug("Manager: ignored frame %s", msg["type"])
                finally:
                    sender.cancel()
                    await asyncio.gather(sender, return_exceptions=True)
            code = ws.close_code
            logger.info("Manager: session closed (%s)", code)
        except asyncio.CancelledError:
            raise
        except ConnectionClosed as e:
            logger.info("Manager: session lost (%s)", e.rcvd.code if e.rcvd is not None else "no close frame")
        except InvalidStatus as e:
            logger.warning("Manager: session refused (HTTP %s)", e.response.status_code)
        except Exception as e:
            logger.warning("Manager: session not opened: %s: %s", type(e).__name__, e)
