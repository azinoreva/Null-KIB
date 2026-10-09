
from __future__ import annotations

import asyncio
import contextlib
import inspect
import os
import secrets
from time import monotonic, time
from typing import Optional
from uuid import uuid4

import httpx
from pydantic import ValidationError
from redis.asyncio import Redis
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError
from websockets.asyncio.client import connect as ws_connect

from app.database.db import SessionLocal
from app.database.models import Peer
from app.log import logger
from app.models.federation import FederationEnvelope, PeerServer
from app.utility.config import settings
from app.utility.federation_crypto import federation_public_key_b64

REST_WINDOW_KEY = "s2s:rest:{server_id}"
WS_CLAIM_KEY = "s2s:ws:{server_id}"

# Distinguishes this process from its siblings. Several uvicorn workers can
# share one Redis, and the claim below is only meaningful per process.
WORKER_ID = f"{os.getpid()}-{uuid4().hex[:8]}"

_client: Optional[httpx.AsyncClient] = None
_sockets: dict[str, "_PeerSocket"] = {}
_locks: dict[str, asyncio.Lock] = {}
_sweeper: Optional[asyncio.Task] = None
_refresher: Optional[asyncio.Task] = None


def _http() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            timeout=settings.directory_timeout_seconds,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )
    return _client


def _lock_for(server_id: str) -> asyncio.Lock:
    lock = _locks.get(server_id)
    if lock is None:
        lock = _locks[server_id] = asyncio.Lock()
    return lock


# ---------------------------------------------------------------------------
# Directory cache (SQL `peers` table + a short in-process cache)
#
# Refresh is a merge, never a replace. A server missing from one response
# keeps its row, because a directory outage must not empty the routing
# table out from under messages that are already in flight.
#
# get_peer runs on every inbound envelope, so reads go through a 60s cache.
# It is per worker; a refresh clears the refreshing worker's cache and the
# others age out within the TTL. Misses are cached too, so a flood of unknown
# sender ids cannot turn into one query per request.
# ---------------------------------------------------------------------------

PEER_CACHE_TTL_SECONDS = 60
PEER_CACHE_MAX_ENTRIES = 1024
_CHUNK = 500

_peer_cache: dict[str, tuple[float, Optional[PeerServer]]] = {}
_list_cache: Optional[tuple[float, list[PeerServer]]] = None


def _invalidate_peer_cache() -> None:
    global _list_cache
    _peer_cache.clear()
    _list_cache = None


def _row_to_peer(row: Peer) -> Optional[PeerServer]:
    try:
        return PeerServer(
            serverId=row.server_id,
            serverUrl=row.server_url,
            publicKey=row.public_key,
        )
    except ValidationError as exc:
        logger.warning("Stored peer %s is unusable: %s", row.server_id, exc)
        return None


def _local_peer() -> Optional[PeerServer]:
    """
    This node's own entry, for peers that learn about us from us rather than
    from the directory. None when we have not been told our own address, in
    which case we are simply left out instead of published with a blank URL.
    """
    if not settings.server_public_url:
        return None
    return PeerServer(
        serverId=settings.server_id,
        serverUrl=settings.server_public_url,
        publicKey=federation_public_key_b64(),
    )


async def _store_peers(peers: dict[str, PeerServer], now: int) -> None:
    """Insert new peers and update known ones in a single transaction."""
    ids = list(peers)
    async with SessionLocal() as db:
        for attempt in (1, 2):
            try:
                existing: set[str] = set()
                for i in range(0, len(ids), _CHUNK):
                    rows = await db.execute(
                        select(Peer.server_id).where(Peer.server_id.in_(ids[i : i + _CHUNK]))
                    )
                    existing.update(server_id for (server_id,) in rows)

                def values(peer: PeerServer) -> dict:
                    return {
                        "server_id": peer.serverId,
                        "server_url": peer.serverUrl,
                        "public_key": peer.publicKey,
                        "last_seen": now,
                    }

                new = [values(p) for sid, p in peers.items() if sid not in existing]
                known = [values(p) for sid, p in peers.items() if sid in existing]
                if new:
                    await db.execute(insert(Peer), new)
                if known:
                    await db.execute(update(Peer), known)  # bulk UPDATE by primary key
                await db.commit()
                return
            except IntegrityError:
                # Another worker inserted the same peer between our check and
                # our insert. Retry once; the check will now see their rows.
                await db.rollback()
                if attempt == 2:
                    raise


async def refresh_directory(redis: Redis) -> int:
    """
    Pull the canonical list from the separate directory application and merge
    it in. Returns how many entries were written. A failed fetch is logged
    and swallowed: the previous cache is still good enough to route with.
    `redis` is unused now and kept so callers do not change.
    """
    if not settings.directory_url:
        return 0

    try:
        response = await _http().get(settings.directory_url)
        response.raise_for_status()
        body = response.json()
    except Exception as exc:
        logger.warning("Directory refresh failed, keeping cached peers: %s", exc)
        return 0

    # Tolerate both {"servers": [...]} and a bare [...] on the wire.
    raw = body.get("servers", []) if isinstance(body, dict) else body
    if not isinstance(raw, list):
        logger.warning("Directory response had no server list, keeping cached peers")
        return 0

    peers: dict[str, PeerServer] = {}
    for entry in raw:
        try:
            peer = PeerServer(**entry)
        except (ValidationError, TypeError) as exc:
            # One bad row should not cost us the rest of the directory.
            logger.warning("Skipping malformed directory entry: %s", exc)
            continue
        peers[peer.serverId] = peer  # a duplicate id in one response: last wins

    if not peers:
        return 0

    await _store_peers(peers, int(time()))
    _invalidate_peer_cache()
    logger.info("Directory refresh stored %d peer server(s)", len(peers))
    return len(peers)


async def start_directory_refresh_loop(redis: Redis) -> None:
    """Fetch once at boot so routing works before the first message, then daily."""
    await refresh_directory(redis)
    interval = max(settings.directory_refresh_seconds, 60)

    async def _loop() -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await refresh_directory(redis)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Directory refresh loop error: %s", exc)

    global _refresher
    _refresher = asyncio.create_task(_loop())


async def stop_directory_refresh_loop() -> None:
    global _refresher
    if _refresher is not None:
        _refresher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _refresher
        _refresher = None


async def get_peer(redis: Redis, server_id: str) -> Optional[PeerServer]:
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
    Everything we know how to reach, including ourselves so a peer can verify
    our signature after one call instead of needing a second round trip.
    """
    global _list_cache
    now = monotonic()
    if _list_cache is not None and _list_cache[0] > now:
        peers = list(_list_cache[1])
    else:
        async with SessionLocal() as db:
            rows = (await db.execute(select(Peer))).scalars().all()
        peers = [p for p in (_row_to_peer(row) for row in rows) if p is not None]
        _list_cache = (now + PEER_CACHE_TTL_SECONDS, list(peers))

    if not any(peer.serverId == settings.server_id for peer in peers):
        local = _local_peer()
        if local is not None:
            peers.append(local)
    return peers


# ---------------------------------------------------------------------------
# REST rate accounting (Redis, unchanged)
#
# A trailing 60s window kept as a zset, so the count is genuinely "in the last
# minute" rather than "since the top of the clock minute".
# ---------------------------------------------------------------------------


async def record_rest_send(redis: Redis, server_id: str, now: float) -> int:
    key = REST_WINDOW_KEY.format(server_id=server_id)
    pipe = redis.pipeline()
    pipe.zremrangebyscore(key, 0, now - settings.s2s_rest_window_seconds)
    pipe.zadd(key, {secrets.token_hex(8): now})
    pipe.expire(key, settings.s2s_rest_window_seconds * 2)
    await pipe.execute()
    return await redis.zcard(key)


async def reset_rest_counter(redis: Redis, server_id: str) -> None:
    """
    Called when a socket opens and when one dies.

    Without the reset the count stays above the threshold and every later
    message reopens a socket instead of ever falling back to REST.
    """
    await redis.delete(REST_WINDOW_KEY.format(server_id=server_id))


# ---------------------------------------------------------------------------
# Single-escalation claim (Redis, unchanged)
#
# The counter is global but the socket pool is per-process, so with several
# uvicorn workers every worker would independently decide to escalate. The
# NX claim means only one worker opens a link to a given peer. The TTL is
# well past the idle timeout so a worker that dies mid-socket releases the
# claim on its own instead of wedging the peer.
# ---------------------------------------------------------------------------


async def claim_escalation(redis: Redis, server_id: str) -> bool:
    key = WS_CLAIM_KEY.format(server_id=server_id)
    ttl = settings.s2s_ws_idle_seconds * 2
    if await redis.set(key, WORKER_ID, nx=True, ex=ttl):
        return True
    if await redis.get(key) != WORKER_ID:
        return False
    # Ours already: refresh the lease so it cannot expire under a live socket.
    await redis.expire(key, ttl)
    return True


async def release_escalation(redis: Redis, server_id: str) -> None:
    key = WS_CLAIM_KEY.format(server_id=server_id)
    if await redis.get(key) == WORKER_ID:
        await redis.delete(key)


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
    """One outbound link to one peer, with a local idle clock and no keepalive."""

    def __init__(self, server_id: str, ws, redis: Redis):
        self.server_id = server_id
        self.ws = ws
        self.redis = redis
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
        await self.ws.send(body)
        self.touch()

    async def start_reader(self) -> None:
        """
        The peer never speaks first, so this only exists to notice the socket
        going away. Without it a half-open link looks healthy until the next
        send trips over it.
        """
        self.reader = asyncio.create_task(self._drain())

    async def _drain(self) -> None:
        try:
            async for _ in self.ws:
                pass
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
        await release_escalation(self.redis, self.server_id)


async def _open_socket(peer: PeerServer, redis: Redis) -> _PeerSocket:
    if not await claim_escalation(redis, peer.serverId):
        raise RuntimeError("another worker already escalated to this peer")

    url = _to_ws_url(peer.serverUrl, "/api/federation/ws")
    ws = await ws_connect(
        url,
        open_timeout=settings.s2s_ws_connect_timeout,
        **_ws_header_kwargs({"X-Federation-Sender": settings.server_id}),
    )
    socket = _PeerSocket(peer.serverId, ws, redis)
    await socket.start_reader()
    _sockets[peer.serverId] = socket
    await reset_rest_counter(redis, peer.serverId)
    logger.info("Escalated to websocket for peer %s", peer.serverId)
    return socket


async def _drop_socket(server_id: str, redis: Redis) -> None:
    socket = _sockets.pop(server_id, None)
    if socket is not None:
        await socket.close()


# ---------------------------------------------------------------------------
# Send path
# ---------------------------------------------------------------------------


async def send_to_peer(peer: PeerServer, envelope: FederationEnvelope, redis: Redis) -> str:
    """
    Deliver one envelope to one peer, upgrading REST -> websocket on the way.

    Returns the transport actually used so the caller can report it. Raises
    if both transports fail, so the caller can record the failure rather than
    silently dropping the message.
    """
    body = envelope.model_dump_json()

    if settings.s2s_ws_enabled:
        socket = _sockets.get(peer.serverId)
        if socket is not None and socket.is_open:
            try:
                async with _lock_for(peer.serverId):
                    await socket.send(body)
                return "websocket"
            except Exception as exc:
                logger.warning("Websocket send to %s failed (%s), falling back", peer.serverId, exc)
                await _drop_socket(peer.serverId, redis)
                await reset_rest_counter(redis, peer.serverId)
        elif socket is not None:
            await _drop_socket(peer.serverId, redis)
            await reset_rest_counter(redis, peer.serverId)

    count = await record_rest_send(redis, peer.serverId, time())

    if settings.s2s_ws_enabled and count > settings.s2s_rest_threshold:
        try:
            async with _lock_for(peer.serverId):
                socket = await _open_socket(peer, redis)
                await socket.send(body)
            return "websocket"
        except Exception as exc:
            logger.warning("Could not escalate to %s (%s), using REST", peer.serverId, exc)
            await _drop_socket(peer.serverId, redis)
            # The counter is spent; the next messages go over REST until it
            # refills, otherwise a peer that refuses websockets pins us at the
            # threshold forever.
            await reset_rest_counter(redis, peer.serverId)

    response = await _http().post(
        f"{peer.serverUrl.rstrip('/')}/api/federation/messages",
        content=body,
        headers={"Content-Type": "application/json"},
    )
    response.raise_for_status()
    return "rest"


# ---------------------------------------------------------------------------
# Idle sweeper
#
# Purely local bookkeeping: it reads no clock from the wire and sends no
# bytes. It is the only thing that ends a link, since neither side pings.
# ---------------------------------------------------------------------------


async def sweep_idle_sockets(redis: Redis) -> None:
    for server_id, socket in list(_sockets.items()):
        if socket.idle_seconds() < settings.s2s_ws_idle_seconds:
            continue
        logger.info("Closing idle websocket to %s (%.0fs)", server_id, socket.idle_seconds())
        await _drop_socket(server_id, redis)
        # The counter was already cleared when the socket opened, so traffic
        # resumes over REST and has to earn its way back to a socket.
        await reset_rest_counter(redis, server_id)


async def start_socket_sweeper(redis: Redis) -> None:
    async def _loop() -> None:
        interval = max(settings.s2s_ws_idle_sweep_seconds, 1)
        while True:
            await asyncio.sleep(interval)
            try:
                await sweep_idle_sockets(redis)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Socket sweeper error: %s", exc)

    global _sweeper
    _sweeper = asyncio.create_task(_loop())


async def stop_all() -> None:
    """Tear every socket and background task down on shutdown."""
    global _sweeper
    for server_id in list(_sockets):
        socket = _sockets.get(server_id)
        if socket is not None:
            with contextlib.suppress(Exception):
                await _drop_socket(server_id, socket.redis)

    if _sweeper is not None:
        _sweeper.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _sweeper
        _sweeper = None

    await stop_directory_refresh_loop()

    global _client
    if _client is not None:
        with contextlib.suppress(Exception):
            await _client.aclose()
        _client = None