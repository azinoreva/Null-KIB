import os
import secrets
from time import time
from typing import Any
from uuid import uuid4

import httpx
from fastapi import APIRouter, Body, Depends
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal, get_db
from app.database.message_store import ack_messages as store_ack
from app.database.message_store import pending_payloads, store_message
from app.models.federation import FederationEnvelope
from app.models.messages import Message, MessageEmit
from app.utility._redis import get_redis_client
from app.utility.auth import require_jwe_auth
from app.utility.config import settings
from app.utility.federation_crypto import sign_payload
from app.utility.peers import get_peer, send_to_peer

protocol_version = int(os.environ.get("PROTOCOL_VERSION", "1"))
router = APIRouter(prefix="", tags=["messages"])

STREAM_MAXLEN = 1000
DB_MESSAGE_TTL_SECONDS = 60 * 60 * 24 * 7
PRESENCE_TTL_SECONDS = int(os.environ.get("PRESENCE_TTL_SECONDS", "20"))
ONLINE_ZSET = "online:users"
WEBSOCKET_MAX_CONNECTIONS = int(os.environ.get("WEBSOCKET_MAX_CONNECTIONS", "1000"))
WEBSOCKET_ADMISSION_WINDOW_SECONDS = int(
    os.environ.get("WEBSOCKET_ADMISSION_WINDOW_SECONDS", "10")
)
WEBSOCKET_ADMISSION_LIMIT = int(os.environ.get("WEBSOCKET_ADMISSION_LIMIT", "100"))
WEBSOCKET_ADMISSION_DELAY_SECONDS = float(
    os.environ.get("WEBSOCKET_ADMISSION_DELAY_SECONDS", "0.1")
)
WEBSOCKET_ACTIVE_KEY = "websocket:active"
WEBSOCKET_ADMISSION_KEY = "websocket:admission"
WEBSOCKET_USER_KEY_PREFIX = "websocket:user:"


def stream_key(user_id: str) -> str:
    return f"stream:messages:{user_id}"


def build_message_emit(message: Message, sender_id: str) -> MessageEmit:
    emit = MessageEmit(
        sender_id=sender_id,
        messageId=str(message.messageId),
        logicalId=str(message.logicalId),
        messageType=message.messageType,
        conversation_id=message.conversationId,
        message=message.message,
        messageOrder=message.messageOrder,
        nonce=message.nonce,
        timestamp=int(time()),
        protocolVersion=protocol_version,
        serverId=settings.server_id,
        senderSequence=message.senderSequence,
    )
    return emit


# ---------------------------------------------------------------------------
# Presence (Redis, unchanged)
#
# One zset, scored with the time each connection's lease runs out. A member is
# "online" while its score is in the future, so a crashed connection ages out
# on its own and there is nothing to clean up.
# ---------------------------------------------------------------------------

# Check-and-set in one round trip. Doing a ZSCORE and then a separate ZADD
# would let two concurrent connections both pass the check before either write
# landed, and both believe they hold the slot.
_ACQUIRE_LUA = """
local online_key = KEYS[1]
local active_key = KEYS[2]
local user_key = KEYS[3]
local now = tonumber(ARGV[2])
local new_score = tonumber(ARGV[3])
local max_connections = tonumber(ARGV[4])
local connection_id = ARGV[1]
local user_id = ARGV[5]

redis.call('ZREMRANGEBYSCORE', active_key, 0, now)
redis.call('ZREMRANGEBYSCORE', online_key, 0, now)

local existing = redis.call('ZSCORE', online_key, user_id)
if existing and tonumber(existing) > now then
    return 0
end
if redis.call('ZCARD', active_key) >= max_connections then
    return -1
end

redis.call('ZADD', active_key, new_score, connection_id)
redis.call('ZADD', online_key, new_score, user_id)
redis.call('SET', user_key, connection_id, 'EX', math.ceil(new_score - now))
return 1
"""

_RELEASE_LUA = """
local connection_id = ARGV[1]
if redis.call('GET', KEYS[2]) == connection_id then
    redis.call('DEL', KEYS[2])
    redis.call('ZREM', KEYS[1], ARGV[2])
    redis.call('ZREM', KEYS[3], connection_id)
end
return 1
"""

_ADMISSION_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_start = now - tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', key, 0, window_start)
if redis.call('ZCARD', key) >= limit then
    return 0
end
redis.call('ZADD', key, now, ARGV[4])
redis.call('EXPIRE', key, math.ceil(tonumber(ARGV[2])))
return 1
"""


async def is_currently_online(redis: Redis, user_id: str, now: float) -> bool:
    score = await redis.zscore(ONLINE_ZSET, user_id)
    return score is not None and score > now


async def try_acquire_connection(redis: Redis, user_id: str) -> tuple[str | None, int]:
    """Take the per-user and global connection slots.

    The result is (connection id, status): 1 means acquired, 0 means the user
    already has a live socket, and -1 means the global cap is full.
    """
    now = time()
    connection_id = str(uuid4())
    result = await redis.eval(
        _ACQUIRE_LUA,
        3,
        ONLINE_ZSET,
        WEBSOCKET_ACTIVE_KEY,
        f"{WEBSOCKET_USER_KEY_PREFIX}{user_id}",
        connection_id,
        now,
        now + PRESENCE_TTL_SECONDS,
        WEBSOCKET_MAX_CONNECTIONS,
        user_id,
    )
    return (connection_id if result == 1 else None, int(result))


async def refresh_connection(redis: Redis, user_id: str, connection_id: str) -> None:
    expires_at = time() + PRESENCE_TTL_SECONDS
    await redis.zadd(ONLINE_ZSET, {user_id: expires_at})
    await redis.zadd(WEBSOCKET_ACTIVE_KEY, {connection_id: expires_at})


async def release_connection(redis: Redis, user_id: str, connection_id: str) -> None:
    await redis.eval(
        _RELEASE_LUA,
        3,
        ONLINE_ZSET,
        f"{WEBSOCKET_USER_KEY_PREFIX}{user_id}",
        WEBSOCKET_ACTIVE_KEY,
        connection_id,
        user_id,
    )


async def admit_connection(redis: Redis, key: str = WEBSOCKET_ADMISSION_KEY,
                           limit: int = WEBSOCKET_ADMISSION_LIMIT) -> bool:
    """
    Sliding-window cap on how fast sockets may be opened.

    `key` and `limit` are parameters so other socket families are admitted on
    their own budget instead of competing with the user-facing one.
    """
    now = time()
    return bool(
        await redis.eval(
            _ADMISSION_LUA,
            1,
            key,
            now,
            WEBSOCKET_ADMISSION_WINDOW_SECONDS,
            limit,
            str(uuid4()),
        )
    )


async def online_count(redis: Redis) -> int:
    """How many users currently hold a live connection lease."""
    now = time()
    await redis.zremrangebyscore(ONLINE_ZSET, 0, now)  # prune anything expired
    return await redis.zcard(ONLINE_ZSET)


# ---------------------------------------------------------------------------
# Buffered messages (SQL) and the live stream (Redis)
# ---------------------------------------------------------------------------

async def pending_message_payloads(redis: Redis, user_id: str) -> list[str]:
    """Every message the server is still holding for [user_id].

    Backs `GET /api/messages` and the socket's backlog flush on connect.
    Entries leave only once the recipient acknowledges them. `redis` is unused
    now and kept so websocket.py's call does not change. Opens its own short
    session so a long-lived socket never holds a connection.
    """
    async with SessionLocal() as db:
        return await pending_payloads(db, user_id)


async def stream_tail_id(redis: Redis, user_id: str) -> str:
    """The newest id in the user's stream, as an XREAD cursor.

    Captured *before* the backlog is flushed so that anything written during
    the flush is still replayed by the live reader. The overlap may re-send a
    message the client already has; it acks by id, so a duplicate is harmless.
    """
    last_id = await redis.xrevrange(stream_key(user_id), count=1)
    return last_id[0][0] if last_id else "0-0"


async def _push_to_streams(redis: Redis, user_ids: list[str], payload: str) -> None:
    pipe = redis.pipeline()
    for user_id in user_ids:
        pipe.xadd(
            stream_key(user_id),
            {"payload": payload},
            maxlen=STREAM_MAXLEN,
            approximate=True,
        )
    await pipe.execute()


async def forward_message(
    server_id: str,
    payload: str,
    recipients: list,
    redis: Redis,
) -> dict[str, Any]:
    """
    Hand one message to the server named by `server_id`.

    The destination is resolved from the cached directory rather than a single
    hardcoded forwarder, so every peer has its own address and its own key.
    """
    peer = await get_peer(redis, server_id)
    if peer is None:
        return {"transport": None, "error": f"unknown server {server_id}"}

    envelope = FederationEnvelope(
        senderId=settings.server_id,
        message=MessageEmit.model_validate_json(payload),
        recipients=recipients,
        timestamp=int(time()),
        nonce=secrets.token_hex(16),
        signature="",
    )
    envelope.signature = sign_payload(envelope.signing_payload())

    try:
        transport = await send_to_peer(peer, envelope, redis)
        return {"transport": transport, "error": None}
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, RuntimeError) as exc:
        return {"transport": None, "error": str(exc)}


async def deliver_inbound(
    emit: MessageEmit,
    recipients: list,
    redis: Redis,
) -> int:
    """
    Land a message that arrived from another server.

    Every recipient is local by definition, so unlike `deliver_message` this
    always writes to the live stream. It deliberately has no forward branch:
    an inbound message is delivered once and stops, which is what keeps a
    message from bouncing between servers forever.

    Order matters: SQL commit first, then the stream. If Redis fails after the
    commit, the message is still in the inbox for pull or reconnect backlog, and
    a retry is safe because store_message skips recipients that already have it.
    """
    payload = emit.model_dump_json()
    user_ids = [recipient.userId for recipient in recipients]
    async with SessionLocal() as db:
        await store_message(
            db,
            emit.messageId,
            payload,
            user_ids,
            int(time()) + DB_MESSAGE_TTL_SECONDS,
        )
    await _push_to_streams(redis, user_ids, payload)
    return len(recipients)


async def deliver_message(
    message: Message,
    sender_id: str,
    redis: Redis,
) -> dict[str, Any]:
    emit = build_message_emit(message, sender_id)
    payload = emit.model_dump_json()
    forwarded: list[str] = []
    forward_errors: dict[str, str] = {}
    user_ids = [recipient.userId for recipient in message.recipient_ids]

    # Behaviour kept from the Redis version: the local buffer is written even
    # when the destination is another server.
    async with SessionLocal() as db:
        await store_message(
            db,
            emit.messageId,
            payload,
            user_ids,
            int(time()) + DB_MESSAGE_TTL_SECONDS,
        )

    if message.serverId == settings.server_id:
        await _push_to_streams(redis, user_ids, payload)
    else:
        result = await forward_message(
            message.serverId, payload, message.recipient_ids, redis
        )
        if result["error"] is None:
            forwarded.append(message.serverId)
        else:
            forward_errors[message.serverId] = result["error"]

    return {
        "messageId": emit.messageId,
        "timestamp": emit.timestamp,
        "forwarded": forwarded,
        "forward_errors": forward_errors,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post("/message", response_model=dict)
async def emit_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    return await deliver_message(message, user["sub"], redis)


@router.post("/presence")
async def presence_check(
    user_ids: list[str] = Body(..., max_length=100),
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    if not user_ids:
        return {}

    now = time()
    scores = await redis.zmscore(ONLINE_ZSET, user_ids)
    return {uid: (score is not None and score > now) for uid, score in zip(user_ids, scores)}


@router.get("/messages")
async def pull_messages(
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    payloads = await pending_payloads(db, user["sub"])
    return [MessageEmit.model_validate_json(payload) for payload in payloads]


@router.post("/messages/ack")
async def ack_messages(
    message_ids: list[str] = Body(..., max_length=100),
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    if not message_ids:
        return {"deleted": 0}
    return {"deleted": await store_ack(db, user["sub"], message_ids)}