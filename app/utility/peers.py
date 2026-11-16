"""
Peer addressing and the websocket link pool.

The routing table is the SQL `peers` table now, and rows land there one of two
ways: an inbound or outbound *link handshake* pins the other server's id, URL
and public key (`pin_peer`), or an operator seeds the table directly. There is
no directory refresh loop any more — the coordinator introduces peers instead.

Socket bookkeeping: one `_PeerSocket` per live link, a local idle clock on
each, and a sweeper that closes links after quiet periods. Neither side
pings, so the sweeper is the only thing that ends a link that stopped
carrying traffic.
"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import os
from time import monotonic, time
from typing import Optional
from uuid import uuid4

from redis.asyncio import Redis
from sqlalchemy import select
from websockets.asyncio.client import connect as ws_connect

from app.database.db import SessionLocal
from app.database.models import Peer
from app.log import logger
from app.models.federation import PeerServer
from app.utility.config import settings
from app.utility.link_keys import link_public_key_b64

# Distinguishes this process from its siblings. Several uvicorn workers can
# share one Redis, so per-worker claims must not collide.
WORKER_ID = f"{os.getpid()}-{uuid4().hex[:8]}"

# A dialing peer's inbound frames land here. The route module registers a
# handler at startup (main.py) instead of peers importing routes, which
# would be circular. Signature: async (raw_text, peer_server_id) -> None.
_inbound_handler = None

PEER_CACHE_TTL_SECONDS = 60
PEER_CACHE_MAX_ENTRIES = 1024
_peer_cache: dict[str, tuple[float, Optional[PeerServer]]] = {}

_sockets: dict[str, "_PeerSocket"] = {}
_locks: dict[str, asyncio.Lock] = {}
_sweeper: Optional[asyncio.Task] = None


def _lock_for(server_id: str) -> asyncio.Lock:
    lock = _locks.get(server_id)
    if lock is None:
        lock = _locks[server_id] = asyncio.Lock()
    return lock


# ---------------------------------------------------------------------------
# Pinned peers (SQL + a short in-process cache)
# ---------------------------------------------------------------------------


def _invalidate_peer_cache() -> None:
    _peer_cache.clear()


def _row_to_peer(row: Peer) -> Optional[PeerServer]:
    try:
        return PeerServer(
            serverId=row.server_id,
            serverUrl=row.server_url,
            publicKey=row.public_key,
        )
    except Exception as exc:
        logger.warning("Stored peer %s is unusable: %s", row.server_id, exc)
        return None


async def get_peer(redis: Redis, server_id: str) -> Optional[PeerServer]:
    """The pinned record for one server id, 60s cached per worker."""
    now = monotonic()
    cached = _peer_cache.get(server_id)
    if cached is not None and cached[0] > now:
        return cached[1]

    async with SessionLocal() as db:
        row = await db.get(Peer, server_id)
    peer = _row_to_peer(row) if row is not None else None

    if len(_peer_cache) >= PEER_CACHE_MAX_ENTRIES:
        _peer_cache.clear()  # bounded: unknown ids cannot grow this forever
    _peer_cache[server_id] = (now + PEER_CACHE_TTL_SECONDS, peer)
    return peer


async def list_peers(redis: Redis) -> list[PeerServer]:
    """
    Everything we have pinned, plus ourselves so a peer can verify our
    signature after one list call instead of a second round trip.
    """
    async with SessionLocal() as db:
        rows = (await db.execute(select(Peer))).scalars().all()
    peers = [p for p in (_row_to_peer(row) for row in rows) if p is not None]

    if not any(peer.serverId == settings.server_id for peer in peers) \
            and settings.server_public_url:
        peers.append(
            PeerServer(
                serverId=settings.server_id,
                serverUrl=settings.server_public_url,
                publicKey=link_public_key_b64(),
            )
        )
    return peers


async def pin_peer(server_id: str, server_url: str, public_key: str) -> None:
    """
    Record (id, url, key) from a completed link handshake. A reconnect just
    refreshes the row; key rotation is allowed because the rotation is what
    the coordinator-token check proves, and a forged key then fails every
    later envelope signature check anyway.
    """
    now = int(time())
    async with SessionLocal() as db:
        row = await db.get(Peer, server_id)
        if row is None:
            db.add(
                Peer(
                    server_id=server_id,
                    server_url=server_url,
                    public_key=public_key,
                    last_seen=now,
                )
            )
        else:
            row.server_url = server_url
            row.public_key = public_key
            row.last_seen = now
        await db.commit()
    _invalidate_peer_cache()
    logger.info("Pinned peer %s (url=%s)", server_id, server_url)


def set_inbound_handler(handler) -> None:
    """Wire up the frame pump for link sockets this process dialed."""
    global _inbound_handler
    _inbound_handler = handler


# ---------------------------------------------------------------------------
# Outbound sockets
# ---------------------------------------------------------------------------


def _ws_is_open(ws) -> bool:
    """
    websockets 14+ replaced `is_closed` with a `state` enum. That enum derives
    from IntEnum, so `str(state)` renders as "1" rather than "OPEN" -- match on
    the name instead of the stringified value.
    """
    is_closed = getattr(ws, "is_closed", None)
    if is_closed is not None:
        return not is_closed
    state = getattr(ws, "state", None)
    if state is not None:
        return getattr(state, "name", None) == "OPEN"
    return getattr(ws, "close_code", None) is None


def _ws_header_kwargs(headers: dict) -> dict:
    """websockets renamed the header kwarg; probe for the one this build has."""
    try:
        params = inspect.signature(ws_connect.__init__).parameters
    except (TypeError, ValueError):
        return {"additional_headers": headers}
    if "additional_headers" in params:
        return {"additional_headers": headers}
    return {"extra_headers": headers}


def _to_ws_url(server_url: str, path: str) -> str:
    base = server_url.rstrip("/")
    if base.startswith("https://"):
        return "wss://" + base[len("https://"):] + path
    if base.startswith("http://"):
        return "ws://" + base[len("http://"):] + path
    raise ValueError(f"cannot derive a websocket URL from {server_url!r}")


class _PeerSocket:
    """One link to one peer, with a local idle clock and no keepalive."""

    def __init__(self, server_id: str, ws):
        self.server_id = server_id
        self.ws = ws
        self.last_activity = time()
        self.reader: Optional[asyncio.Task] = None

    @property
    def is_open(self) -> bool:
        return _ws_is_open(self.ws)

    def touch(self) -> None:
        self.last_activity = time()

    def idle_seconds(self) -> float:
        return time() - self.last_activity

    async def send(self, body: str) -> None:
        # websockets client exposes `send`; a server-side ASGI socket exposes
        # `send_text`. Sending must work through both.
        if hasattr(self.ws, "send_text"):
            await self.ws.send_text(body)
        else:
            await self.ws.send(body)
        self.touch()

    async def start_reader(self) -> None:
        """
        Client-dialled links consume nothing themselves, so the reader's job
        is exactly two-fold: hand inbound frames to the registered handler,
        and notice the socket going away. Without it a half-open link looks
        healthy until the next send trips over it. Server-side sockets do not
        need it -- the route's receive loop is the reader.
        """
        if self.reader is None:
            self.reader = asyncio.create_task(self._drain())

    async def _drain(self) -> None:
        handler = _inbound_handler
        try:
            async for raw in self.ws:
                if handler is not None and raw:
                    try:
                        await handler(str(raw), self.server_id)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.warning("Inbound frame from %s failed: %s", self.server_id, exc)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            self.touch()

    async def close(self) -> None:
        if self.reader is not None:
            self.reader.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self.reader
            self.reader = None
        with contextlib.suppress(Exception):
            await self.ws.close()
        if _sockets.get(self.server_id) is self:
            _sockets.pop(self.server_id, None)


async def open_link_socket(server_id: str, server_url: str, hello: str) -> _PeerSocket:
    """
    Dial a peer's federation websocket and authenticate it with the link-call
    frame as the first message. Registers the socket as this process's link
    to that peer and starts the frame pump before sending the hello, so the
    peer's response is handled rather than lost. Returns the existing socket
    when this process already holds an open one.
    """
    async with _lock_for(server_id):
        existing = _sockets.get(server_id)
        if existing is not None and existing.is_open:
            return existing

        url = _to_ws_url(server_url, "/api/federation/ws")
        ws = await ws_connect(
            url,
            open_timeout=settings.link_timeout_seconds,
            # The hint is this server's own id (the hello's `serverId`), not the
            # peer's — the acceptor refuses a header that does not match it.
            **_ws_header_kwargs({"X-Federation-Sender": settings.server_id}),
        )
        socket = _PeerSocket(server_id, ws)
        await socket.start_reader()
        _sockets[server_id] = socket
        await socket.send(hello)
        logger.info("Dialled websocket link to peer %s", server_id)
        return socket


async def attach_inbound_socket(server_id: str, ws) -> _PeerSocket:
    """
    Register the server-side end of a peer's dial as this process's link.
    The route's receive loop reads frames; `reader` stays None here so the
    sweeper does not double-consume.
    """
    async with _lock_for(server_id):
        await _pop_socket(server_id)  # a fresh dial replaces any stale entry
        socket = _PeerSocket(server_id, ws)
        _sockets[server_id] = socket
        socket.touch()
        logger.info("Accepted inbound websocket link from peer %s", server_id)
        return socket


async def send_open(server_id: str, body: str) -> Optional[str]:
    """
    Send on an already-open link, if this process holds one. Returns the
    transport name on success, None when there is no open link here (another
    worker may hold it — callers queue and fall back).
    """
    socket = _sockets.get(server_id)
    if socket is None:
        return None
    if not socket.is_open:
        await drop_socket(server_id)
        return None
    try:
        async with _lock_for(server_id):
            await socket.send(body)
        return "websocket"
    except Exception as exc:
        logger.warning("Websocket send to %s failed (%s); link dropped", server_id, exc)
        await drop_socket(server_id)
        return None


async def await_open_socket(server_id: str, timeout: float) -> Optional[_PeerSocket]:
    """Wait for a link to this peer to show up in this process's pool."""
    deadline = time() + max(timeout, 0.5)
    while time() < deadline:
        socket = _sockets.get(server_id)
        if socket is not None and socket.is_open:
            return socket
        if socket is not None and not socket.is_open:
            await drop_socket(server_id)
        await asyncio.sleep(0.25)
    return None


async def drop_socket(server_id: str) -> None:
    socket = _sockets.pop(server_id, None)
    if socket is not None:
        await socket.close()


async def _pop_socket(server_id: str) -> None:
    socket = _sockets.pop(server_id, None)
    if socket is not None:
        await socket.close()


# ---------------------------------------------------------------------------
# Idle sweeper
#
# Purely local bookkeeping: it reads no clock from the wire and sends no
# bytes. It is the only thing that ends a link, since neither side pings.
# ---------------------------------------------------------------------------


async def sweep_idle_sockets() -> None:
    for server_id, socket in list(_sockets.items()):
        if socket.idle_seconds() < settings.s2s_ws_idle_seconds:
            continue
        logger.info(
            "Closing idle websocket link to %s (%.0fs)",
            server_id,
            socket.idle_seconds(),
        )
        await drop_socket(server_id)


async def start_socket_sweeper() -> None:
    async def _loop() -> None:
        interval = max(settings.s2s_ws_idle_sweep_seconds, 1)
        while True:
            await asyncio.sleep(interval)
            try:
                await sweep_idle_sockets()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Socket sweeper error: %s", exc)

    global _sweeper
    _sweeper = asyncio.create_task(_loop())


async def stop_all() -> None:
    """Tear every link socket down on shutdown."""
    for server_id in list(_sockets):
        socket = _sockets.get(server_id)
        if socket is not None:
            with contextlib.suppress(Exception):
                await drop_socket(server_id)

    if _sweeper is not None:
        _sweeper.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _sweeper
        _sweeper = None
