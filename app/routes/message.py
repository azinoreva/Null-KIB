import os
from time import time
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal, get_db
from app.database.message_store import ack_messages as store_ack
from app.database.message_store import pending_payloads, store_message
from app.models.messages import Message, MessageEmit
from app.utility import relay
from app.utility._redis import get_redis_client
from app.utility.auth import require_jwe_auth
from app.utility.config import settings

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
WEBSOCKET_OPENED_KEY = "websocket:opened"
WEBSOCKET_CONN_KEY = "websocket:conn"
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
#
# Sockets are never refused for being too many. Two side structures make the
# "drop the oldest" policy possible:
#   - `websocket:opened`  zset of connection ids scored with connect time, so
#     the longest-lived sockets can be found with one ZRANGEBYSCORE.
#   - `websocket:conn`    hash of connection id → user id, so an evicted
#     connection's presence lease and user key can be cleared atomically.
# A displaced socket is not told directly; it notices its user key no longer
# names it (see the lease watchdog in websocket.py) and closes itself.
# ---------------------------------------------------------------------------

# Check-and-set in one round trip. Doing a ZSCORE and then a separate ZADD
# would let two concurrent connections both pass the check before either write
# landed, and both believe they hold the slot.
_ACQUIRE_LUA = """
local online_key = KEYS[1]
local active_key = KEYS[2]
local opened_key = KEYS[3]
local conn_user_key = KEYS[4]
local user_key = KEYS[5]
local connection_id = ARGV[1]
local now = tonumber(ARGV[2])
local new_score = tonumber(ARGV[3])
local max_connections = tonumber(ARGV[4])
local user_id = ARGV[5]
local user_key_prefix = ARGV[6]

-- 1. Reap dead sockets first: an expired lease frees its own slot. (The
--    dynamically built user key is fine here: this Redis is standalone, not
--    clustered, so key names need not be declared up front.)
local dead = redis.call('ZRANGEBYSCORE', active_key, 0, now)
for _, dead_id in ipairs(dead) do
    local dead_user = redis.call('HGET', conn_user_key, dead_id)
    redis.call('ZREM', opened_key, dead_id)
    redis.call('HDEL', conn_user_key, dead_id)
    if dead_user then
        local current = redis.call('GET', user_key_prefix .. dead_user)
        if current == dead_id then
            redis.call('DEL', user_key_prefix .. dead_user)
            redis.call('ZREM', online_key, dead_user)
        end
    end
end
redis.call('ZREMRANGEBYSCORE', active_key, 0, now)
redis.call('ZREMRANGEBYSCORE', online_key, 0, now)

-- 2. The caller already holds a live socket: the older one loses to this
--    newer one instead of the newer one being refused.
local previous = redis.call('GET', user_key)
if previous then
    redis.call('ZREM', active_key, previous)
    redis.call('ZREM', opened_key, previous)
    redis.call('HDEL', conn_user_key, previous)
    redis.call('DEL', user_key)
end

-- 3. At the global cap: evict the longest-lived sockets until there is room.
while redis.call('ZCARD', active_key) >= max_connections do
    local oldest = redis.call('ZRANGEBYSCORE', opened_key, 0, '+inf', 'LIMIT', 0, 1)
    local evicted = false
    for _, victim in ipairs(oldest) do
        redis.call('ZREM', opened_key, victim)
        if redis.call('ZSCORE', active_key, victim) then
            local victim_user = redis.call('HGET', conn_user_key, victim)
            redis.call('ZREM', active_key, victim)
            redis.call('HDEL', conn_user_key, victim)
            if victim_user then
                local current = redis.call('GET', user_key_prefix .. victim_user)
                if current == victim then
                    redis.call('DEL', user_key_prefix .. victim_user)
                    redis.call('ZREM', online_key, victim_user)
                end
            end
            evicted = true
        end
    end
    if not evicted then
        -- `opened` exhausted while `active` is full: state has drifted (e.g.
        -- keys were written by an older build). Do not loop forever; fall
        -- through to the cap check and refuse this one socket.
        break
    end
end
if redis.call('ZCARD', active_key) >= max_connections then
    return -1
end

-- 4. The new connection takes the slots.
redis.call('ZADD', active_key, new_score, connection_id)
redis.call('ZADD', opened_key, now, connection_id)
redis.call('HSET', conn_user_key, connection_id, user_id)
redis.call('ZADD', online_key, new_score, user_id)
redis.call('SET', user_key, connection_id, 'EX', math.ceil(new_score - now))
return 1
"""

_RELEASE_LUA = """
local connection_id = ARGV[1]
local user_id = ARGV[2]
if redis.call('GET', KEYS[2]) == connection_id then
    redis.call('DEL', KEYS[2])
    redis.call('ZREM', KEYS[1], user_id)
    redis.call('ZREM', KEYS[3], connection_id)
    redis.call('ZREM', KEYS[4], connection_id)
    redis.call('HDEL', KEYS[5], connection_id)
end
return 1
"""

# Refresh the lease only while this connection still owns the user key. Once
# a socket has been displaced (or timed out), it stops refreshing, so its
# slots go to whoever holds the lease now.
_REFRESH_LUA = """
local online_key = KEYS[1]
local active_key = KEYS[2]
local user_key = KEYS[3]
local expires_at = tonumber(ARGV[1])
local user_id = ARGV[2]
local connection_id = ARGV[3]
local ttl = tonumber(ARGV[4])

if redis.call('GET', user_key) == connection_id then
    redis.call('ZADD', online_key, expires_at, user_id)
    redis.call('ZADD', active_key, expires_at, connection_id)
    redis.call('EXPIRE', user_key, ttl)
    return 1
end
return 0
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

    The result is (connection id, status): 1 means acquired, and -1 means the
    cap could not be cleared even after evicting the oldest sockets — only
    possible when Redis state has drifted. Neither the global cap nor an
    existing socket for the same user refuses the new connection: older
    sockets are dropped to make room, and a displaced socket notices it lost
    its lease (websocket.py's watchdog) and closes itself.
    """
    now = time()
    connection_id = str(uuid4())
    result = await redis.eval(
        _ACQUIRE_LUA,
        5,
        ONLINE_ZSET,
        WEBSOCKET_ACTIVE_KEY,
        WEBSOCKET_OPENED_KEY,
        WEBSOCKET_CONN_KEY,
        f"{WEBSOCKET_USER_KEY_PREFIX}{user_id}",
        connection_id,
        now,
        now + PRESENCE_TTL_SECONDS,
        WEBSOCKET_MAX_CONNECTIONS,
        user_id,
        WEBSOCKET_USER_KEY_PREFIX,
    )
    return (connection_id if result == 1 else None, int(result))


async def refresh_connection(redis: Redis, user_id: str, connection_id: str) -> None:
    expires_at = time() + PRESENCE_TTL_SECONDS
    await redis.eval(
        _REFRESH_LUA,
        3,
        ONLINE_ZSET,
        WEBSOCKET_ACTIVE_KEY,
        f"{WEBSOCKET_USER_KEY_PREFIX}{user_id}",
        expires_at,
        user_id,
        connection_id,
        PRESENCE_TTL_SECONDS,
    )


async def release_connection(redis: Redis, user_id: str, connection_id: str) -> None:
    await redis.eval(
        _RELEASE_LUA,
        5,
        ONLINE_ZSET,
        f"{WEBSOCKET_USER_KEY_PREFIX}{user_id}",
        WEBSOCKET_ACTIVE_KEY,
        WEBSOCKET_OPENED_KEY,
        WEBSOCKET_CONN_KEY,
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

    Ordering lives in `relay.deliver`: if a link is already open it goes over
    it at once, otherwise the signed envelope is queued in the outbox and the
    coordinator handshake runs after the message is durable.
    """
    return await relay.deliver(server_id, payload, recipients, redis)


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