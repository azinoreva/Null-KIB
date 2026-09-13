# app/routers/messages.py
import uuid, os, asyncio
from time import time
from typing import Optional
from redis.exceptions import ConnectionError, TimeoutError

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Header
from fastapi.responses import StreamingResponse
from starlette.status import HTTP_403_FORBIDDEN
from redis.asyncio import Redis

from app.models.messages import Message, MessageEmit
from app.utility.auth import require_jwe_auth
from app.utility._redis import get_redis_client
from app.utility.config import settings

PRESENCE_TTL_SECONDS = int(os.environ.get("PRESENCE_TTL_SECONDS", "20"))
SSE_BLOCK_MS = 15000  # how long each XREAD blocks waiting for new stream entries

protocol_version = int(os.environ.get("PROTOCOL_VERSION", "1"))
router = APIRouter(prefix="", tags=["messages"])

STREAM_MAXLEN = 1000
DB_MESSAGE_TTL_SECONDS = 60 * 60 * 24 * 7  # how long an unpulled message survives in the "db"


def stream_key(user_id: str) -> str:
    return f"stream:messages:{user_id}"


def db_index_key(user_id: str) -> str:
    return f"db:messages:index:{user_id}"


def db_message_key(user_id: str, message_id: str) -> str:
    return f"db:messages:{user_id}:{message_id}"


@router.post("/message", response_model=dict)
async def emit_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    timestamp = int(time.time())
    emit = MessageEmit(
        recipient_ids=message.recipient_ids,
        messageId=str(message.messageId),
        logicalId=str(message.logicalId),
        messageType=message.messageType,
        conversationId=message.conversationId,
        message=message.message,
        messageOrder=message.messageOrder,
        nonce=message.nonce,
        timestamp=timestamp,
        protocolVersion=protocol_version,
        serverId=settings.server_id,
        senderSequence=message.senderSequence,
    )

    payload = emit.model_dump_json()

    pipe = redis.pipeline()
    for recipient in message.recipient_ids:
        # 1. Real-time transport — for anyone currently subscribed via SSE
        pipe.xadd(
            stream_key(recipient.userId),
            {"payload": payload},
            maxlen=STREAM_MAXLEN,
            approximate=True,
        )
        # 2. Durable "db" copy — for pull/ack, independent of streams
        pipe.set(db_message_key(recipient.userId, emit.messageId), payload, ex=DB_MESSAGE_TTL_SECONDS)
        pipe.sadd(db_index_key(recipient.userId), emit.messageId)
    await pipe.execute()

    return {"message_sent": timestamp }



def presence_key(user_id: str) -> str:
    return f"online:{user_id}"



ONLINE_ZSET = "online:users"




    # app/routers/messages.py
import uuid, os, asyncio
from time import time
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Header
from fastapi.responses import StreamingResponse
from starlette.status import HTTP_403_FORBIDDEN
from redis.asyncio import Redis
import redis.exceptions

from app.models.messages import Message, MessageEmit
from app.utility.auth import require_jwe_auth
from app.utility._redis import get_redis_client
from app.utility.config import settings

PRESENCE_TTL_SECONDS = int(os.environ.get("PRESENCE_TTL_SECONDS", "20"))
SSE_BLOCK_MS = 15000  # how long each XREAD blocks waiting for new stream entries

protocol_version = int(os.environ.get("PROTOCOL_VERSION", "1"))
router = APIRouter(prefix="", tags=["messages"])

STREAM_MAXLEN = 1000
DB_MESSAGE_TTL_SECONDS = 60 * 60 * 24 * 7  # how long an unpulled message survives in the "db"


def stream_key(user_id: str) -> str:
    return f"stream:messages:{user_id}"


def db_index_key(user_id: str) -> str:
    return f"db:messages:index:{user_id}"


def db_message_key(user_id: str, message_id: str) -> str:
    return f"db:messages:{user_id}:{message_id}"


@router.post("/message", response_model=dict)
async def emit_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    # FIX: `time` was imported as the function (`from time import time`), not the
    # module, so `time.time()` raised AttributeError. Call the imported function
    # directly, same as everywhere else in this file.
    timestamp = int(time())
    user_id = user["sub"]
    emit = MessageEmit(
        recipient_ids=message.recipient_ids,
        sender_id = user_id,
        messageId=str(message.messageId),
        logicalId=str(message.logicalId),
        messageType=message.messageType,
        conversation_id=message.conversationId,
        message=message.message,
        messageOrder=message.messageOrder,
        nonce=message.nonce,
        timestamp=timestamp,
        protocolVersion=protocol_version,
        serverId=settings.server_id,
        senderSequence=message.senderSequence,
    )

    payload = emit.model_dump_json()

    pipe = redis.pipeline()
    for recipient in message.recipient_ids:
        # 1. Real-time transport — for anyone currently subscribed via SSE
        pipe.xadd(
            stream_key(recipient.userId),
            {"payload": payload},
            maxlen=STREAM_MAXLEN,
            approximate=True,
        )
        # 2. Durable "db" copy — for pull/ack, independent of streams
        pipe.set(db_message_key(recipient.userId, emit.messageId), payload, ex=DB_MESSAGE_TTL_SECONDS)
        pipe.sadd(db_index_key(recipient.userId), emit.messageId)
    await pipe.execute()

    return {"message_sent": timestamp}


def presence_key(user_id: str) -> str:
    return f"online:{user_id}"


ONLINE_ZSET = "online:users"

# FIX: try_acquire_connection previously did a ZSCORE check then a separate ZADD
# write — two round trips, so two concurrent /subscribe requests for the same
# user_id could both pass the check before either write landed, both believing
# they'd won the single-connection slot. This Lua script makes check-and-set
# atomic on the Redis server side: it only sets the score if the member is
# absent or its existing score has already expired (<= now).
_ACQUIRE_LUA = """
local key = KEYS[1]
local member = ARGV[1]
local now = tonumber(ARGV[2])
local new_score = tonumber(ARGV[3])

local existing = redis.call('ZSCORE', key, member)
if existing and tonumber(existing) > now then
    return 0
end

redis.call('ZADD', key, new_score, member)
return 1
"""


async def is_currently_online(redis: Redis, user_id: str, now: float) -> bool:
    score = await redis.zscore(ONLINE_ZSET, user_id)
    return score is not None and score > now


async def try_acquire_connection(redis: Redis, user_id: str) -> bool:
    """
    Returns True if this connection now owns the single slot for user_id.
    Returns False if another live connection already holds it.
    A stale entry left behind by a crashed connection (score already in
    the past) is treated as free and gets taken over automatically.

    Atomic server-side check-and-set (see _ACQUIRE_LUA) — avoids the race
    where two concurrent callers could both pass a client-side ZSCORE check
    before either ZADD write landed.
    """
    now = time()
    new_score = now + PRESENCE_TTL_SECONDS
    result = await redis.eval(_ACQUIRE_LUA, 1, ONLINE_ZSET, user_id, now, new_score)
    return bool(result)


async def refresh_connection(redis: Redis, user_id: str):
    await redis.zadd(ONLINE_ZSET, {user_id: time() + PRESENCE_TTL_SECONDS})


async def release_connection(redis: Redis, user_id: str):
    await redis.zrem(ONLINE_ZSET, user_id)


async def online_count(redis: Redis) -> int:
    now = time()
    await redis.zremrangebyscore(ONLINE_ZSET, 0, now)  # prune anything expired
    return await redis.zcard(ONLINE_ZSET)


@router.get("/subscribe")
async def subscribe(
    request: Request,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
):
    user_id = user["sub"]
    if not user_id:
        raise HTTPException(status_code=401, detail="Unauthorized")

    if not await try_acquire_connection(redis, user_id):
        raise HTTPException(status_code=409, detail="Already connected elsewhere")

    key = stream_key(user_id)
    last_id = last_event_id or "$"

    async def event_generator():
        current_id = last_id
        try:
            while True:
                if await request.is_disconnected():
                    break

                # FIX: XREAD's BLOCK=SSE_BLOCK_MS tells *Redis* to hold the
                # connection for up to 15s waiting on new entries. But the
                # redis-py client also enforces its own client-side socket
                # read timeout, independent of BLOCK. If that socket timeout
                # is <= SSE_BLOCK_MS (or unset/low by default), the client
                # gives up and raises TimeoutError before Redis's own BLOCK
                # window elapses — which is routine, not fatal, and was
                # previously uncaught, killing the whole SSE stream.
                try:
                    result = await redis.xread({key: current_id}, block=SSE_BLOCK_MS, count=50)
                except ConnectionError or TimeoutError:
                    await refresh_connection(redis, user_id)
                    yield ": keepalive\n\n"
                    continue

                await refresh_connection(redis, user_id)

                if not result:
                    yield ": keepalive\n\n"
                    continue

                for _, entries in result:
                    for entry_id, fields in entries:
                        current_id = entry_id
                        payload = fields.get("payload") or fields.get(b"payload")
                        if isinstance(payload, bytes):
                            payload = payload.decode("utf-8")
                        if isinstance(entry_id, bytes):
                            entry_id = entry_id.decode("utf-8")
                        yield f"id: {entry_id}\nevent: message\ndata: {payload}\n\n"
        finally:
            await release_connection(redis, user_id)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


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
    redis: Redis = Depends(get_redis_client),
):
    """
    Reads from the Redis "db" (SET/index), not from the stream.
    Returns everything currently stored for this user.
    """
    user_id = user["sub"]
    message_ids = await redis.smembers(db_index_key(user_id))
    if not message_ids:
        return []

    message_ids = [mid.decode() if isinstance(mid, bytes) else mid for mid in message_ids]
    keys = [db_message_key(user_id, mid) for mid in message_ids]
    payloads = await redis.mget(keys)

    results = []
    for mid, payload in zip(message_ids, payloads):
        if payload is None:
            continue  # entry expired (TTL) but the id lingered in the index — skip it
        results.append(MessageEmit.model_validate_json(payload))
    return results


@router.post("/messages/ack")
async def ack_messages(
    message_ids: list[str] = Body(..., max_length=100),
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Client calls this after it has durably saved messages from GET /messages.
    Deletes exactly those message_ids from the db (both the content keys and the index).
    """
    if not message_ids:
        return {"deleted": 0}

    user_id = user["sub"]
    pipe = redis.pipeline()
    for mid in message_ids:
        pipe.delete(db_message_key(user_id, mid))
    pipe.srem(db_index_key(user_id), *message_ids)
    results = await pipe.execute()

    deleted_count = sum(1 for r in results[:-1] if r)  # count of DEL calls that actually removed something
    return {"deleted": deleted_count}